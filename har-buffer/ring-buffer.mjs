/**
 * Bounded HAR 1.2 Ring Buffer with O(1)-amortized eviction, UTF-8-safe streaming truncation,
 * NaN-proof finite ceiling validation, container scoping, and byte-budget pagination
 * (so exports stay cleanly under Firefox's 1 MiB Native Messaging reply cap).
 */

import { scrubHeadersForAudit } from '../protocol/capabilities.mjs';
import { clampFiniteInt, MAX_NATIVE_REPLY_BYTES } from '../protocol/schema.mjs';

function byteLengthOf(value) {
  return Buffer.byteLength(typeof value === 'string' ? value : JSON.stringify(value), 'utf8');
}

/**
 * Truncate string to at most `maxBytes` UTF-8 bytes WITHOUT allocating a full-body Buffer
 * and WITHOUT splitting multi-byte UTF-8 code points (zero U+FFFD overflow).
 */
function truncateUtf8Safe(input, maxBytes) {
  if (!input) return { text: '', truncated: false, originalBytes: 0 };
  const str = String(input);
  const originalBytes = Buffer.byteLength(str, 'utf8');
  if (originalBytes <= maxBytes) {
    return { text: str, truncated: false, originalBytes };
  }
  let used = 0;
  let endIdx = 0;
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i);
    const charBytes = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (used + charBytes > maxBytes) break;
    used += charBytes;
    const step = cp > 0xffff ? 2 : 1;
    i += step;
    endIdx = i;
  }
  return {
    text: str.slice(0, endIdx),
    truncated: true,
    originalBytes,
  };
}

export class BoundedHarRingBuffer {
  #maxEntries;
  #maxTotalBytes;
  #maxBodyBytesPerEntry;
  #captureBodies;
  #entries = []; // Head-indexed circular queue (compacted when head > 64 && head * 2 >= length)
  #head = 0;
  #totalBytes = 0;
  #evictedCount = 0;
  #recordedCount = 0;

  constructor(options = {}) {
    this.#maxEntries = clampFiniteInt(options.maxEntries, 500, 1, 50_000, 'maxEntries');
    this.#maxTotalBytes = clampFiniteInt(options.maxTotalBytes, 8 * 1024 * 1024, 4096, 128 * 1024 * 1024, 'maxTotalBytes');
    this.#maxBodyBytesPerEntry = clampFiniteInt(options.maxBodyBytesPerEntry, 32 * 1024, 256, 2 * 1024 * 1024, 'maxBodyBytesPerEntry');
    this.#captureBodies = options.captureBodies ?? true;
  }

  get #length() {
    return this.#entries.length - this.#head;
  }

  configure(options = {}) {
    if (options.maxEntries !== undefined) {
      this.#maxEntries = clampFiniteInt(options.maxEntries, this.#maxEntries, 1, 50_000, 'maxEntries');
    }
    if (options.maxTotalBytes !== undefined) {
      this.#maxTotalBytes = clampFiniteInt(options.maxTotalBytes, this.#maxTotalBytes, 4096, 128 * 1024 * 1024, 'maxTotalBytes');
    }
    if (options.maxBodyBytesPerEntry !== undefined) {
      this.#maxBodyBytesPerEntry = clampFiniteInt(options.maxBodyBytesPerEntry, this.#maxBodyBytesPerEntry, 256, 2 * 1024 * 1024, 'maxBodyBytesPerEntry');
    }
    if (options.captureBodies !== undefined) {
      this.#captureBodies = Boolean(options.captureBodies);
    }
    this.#enforceLimits();
    return this.stats();
  }

  record(raw) {
    const startedDateTime = raw.startedDateTime ?? new Date().toISOString();
    const durationMs = Number.isFinite(raw.time) ? Number(raw.time) : 0;

    const reqBody = this.#captureBodies
      ? truncateUtf8Safe(raw.requestBody ?? '', this.#maxBodyBytesPerEntry)
      : { text: '', truncated: Boolean(raw.requestBody), originalBytes: byteLengthOf(raw.requestBody ?? '') };
    const resBody = this.#captureBodies
      ? truncateUtf8Safe(raw.responseBody ?? '', this.#maxBodyBytesPerEntry)
      : { text: '', truncated: Boolean(raw.responseBody), originalBytes: byteLengthOf(raw.responseBody ?? '') };

    const entry = {
      startedDateTime,
      time: durationMs,
      _tabId: raw.tabId ?? null,
      _cookieStoreId: raw.cookieStoreId ?? 'firefox-default',
      request: {
        method: String(raw.method ?? 'GET').toUpperCase(),
        url: String(raw.url ?? ''),
        httpVersion: String(raw.httpVersion ?? 'HTTP/1.1'),
        cookies: Array.isArray(raw.requestCookies) ? raw.requestCookies : [],
        headers: Array.isArray(raw.requestHeaders) ? raw.requestHeaders : [],
        queryString: Array.isArray(raw.queryString) ? raw.queryString : [],
        headersSize: Number(raw.requestHeadersSize ?? -1),
        bodySize: reqBody.originalBytes,
        ...(reqBody.text ? {
          postData: {
            mimeType: String(raw.requestMimeType ?? 'application/octet-stream'),
            text: reqBody.text,
            ...(reqBody.truncated ? { _truncated: true } : {}),
          },
        } : {}),
      },
      response: {
        status: Number(raw.status ?? 0),
        statusText: String(raw.statusText ?? ''),
        httpVersion: String(raw.httpVersion ?? 'HTTP/1.1'),
        cookies: Array.isArray(raw.responseCookies) ? raw.responseCookies : [],
        headers: Array.isArray(raw.responseHeaders) ? raw.responseHeaders : [],
        content: {
          size: resBody.originalBytes,
          mimeType: String(raw.responseMimeType ?? 'text/plain'),
          ...(resBody.text ? { text: resBody.text } : {}),
          ...(resBody.truncated ? { _truncated: true } : {}),
        },
        redirectURL: String(raw.redirectURL ?? ''),
        headersSize: Number(raw.responseHeadersSize ?? -1),
        bodySize: resBody.originalBytes,
      },
      cache: {},
      timings: raw.timings ?? { send: 0, wait: durationMs, receive: 0 },
    };

    let finalEntry = entry;
    let finalBytes = byteLengthOf(finalEntry);
    this.#recordedCount++;

    if (finalBytes > this.#maxTotalBytes) {
      finalEntry = {
        ...entry,
        request: { ...entry.request, postData: undefined },
        response: { ...entry.response, content: { size: resBody.originalBytes, mimeType: entry.response.content.mimeType, _omittedForBudget: true } },
      };
      finalBytes = byteLengthOf(finalEntry);
    }

    this.#entries.push({
      entry: finalEntry,
      bytes: finalBytes,
      tabId: finalEntry._tabId,
      cookieStoreId: finalEntry._cookieStoreId,
    });
    this.#totalBytes += finalBytes;
    this.#enforceLimits();
    return finalEntry;
  }

  #enforceLimits() {
    while (
      this.#length > this.#maxEntries
      || (this.#length > 0 && this.#totalBytes > this.#maxTotalBytes)
    ) {
      const dropped = this.#entries[this.#head];
      this.#entries[this.#head] = undefined;
      this.#head++;
      if (dropped) {
        this.#totalBytes = Math.max(0, this.#totalBytes - dropped.bytes);
        this.#evictedCount++;
      }
    }
    if (this.#head > 64 && this.#head * 2 >= this.#entries.length) {
      this.#entries = this.#entries.slice(this.#head);
      this.#head = 0;
    }
  }

  exportHar(filter = {}) {
    const tabId = filter.tabId ?? null;
    const cookieStoreId = filter.cookieStoreId ?? null;
    const allowedContainerIds = filter.allowedContainerIds ? new Set(filter.allowedContainerIds) : null;
    const scrubSecrets = Boolean(filter.scrubSecrets);
    const cursor = clampFiniteInt(filter.cursor, 0, 0, 1_000_000, 'cursor');
    const maxBytes = clampFiniteInt(filter.maxBytes, MAX_NATIVE_REPLY_BYTES, 4096, 16 * 1024 * 1024, 'maxBytes');

    const matching = [];
    for (let i = this.#head; i < this.#entries.length; i++) {
      const item = this.#entries[i];
      if (!item) continue;
      if (tabId !== null && item.tabId !== tabId) continue;
      if (cookieStoreId !== null && item.cookieStoreId !== cookieStoreId) continue;
      if (allowedContainerIds && !allowedContainerIds.has(item.cookieStoreId)) continue;
      matching.push(item);
    }

    const pageEntries = [];
    const envelopeOverhead = 384; // HAR envelope + pagination metadata overhead
    let pageBytes = envelopeOverhead;
    let idx = cursor;
    for (; idx < matching.length; idx++) {
      const item = matching[idx];
      let outEntry = !scrubSecrets
        ? item.entry
        : {
            ...item.entry,
            request: { ...item.entry.request, cookies: [], headers: scrubHeadersForAudit(item.entry.request.headers) },
            response: { ...item.entry.response, cookies: [], headers: scrubHeadersForAudit(item.entry.response.headers) },
          };
      let entryBytes = byteLengthOf(outEntry) + 2;
      if (pageEntries.length > 0 && pageBytes + entryBytes > maxBytes) {
        break;
      }
      // Guarantee even a single oversized entry fits strictly inside maxBytes and advances cursor cleanly
      if (pageEntries.length === 0 && pageBytes + entryBytes > maxBytes) {
        const stripped = {
          ...outEntry,
          request: {
            ...outEntry.request,
            ...(outEntry.request.postData ? { postData: { mimeType: outEntry.request.postData.mimeType, text: '', _truncatedForTransport: true } } : {}),
          },
          response: {
            ...outEntry.response,
            content: {
              size: outEntry.response.content.size,
              mimeType: outEntry.response.content.mimeType,
              _truncatedForTransport: true,
            },
          },
        };
        const baseBytes = byteLengthOf(stripped) + 64;
        const bodyBudget = Math.max(0, maxBytes - pageBytes - baseBytes);
        if (bodyBudget > 64 && outEntry.response.content?.text) {
          const fit = truncateUtf8Safe(outEntry.response.content.text, bodyBudget);
          stripped.response.content.text = fit.text;
        } else {
          stripped.response.content._omittedForTransport = true;
        }
        outEntry = stripped;
        entryBytes = byteLengthOf(outEntry) + 2;
        if (pageBytes + entryBytes > maxBytes) {
          // Extreme small maxBytes: trim headers too so transport cap is never violated
          outEntry = {
            startedDateTime: outEntry.startedDateTime,
            time: outEntry.time,
            _tabId: outEntry._tabId,
            _cookieStoreId: outEntry._cookieStoreId,
            _truncatedForTransport: true,
            request: { method: outEntry.request.method, url: outEntry.request.url.slice(0, 256), headers: [], cookies: [] },
            response: { status: outEntry.response.status, headers: [], cookies: [], content: { size: outEntry.response.content.size, mimeType: outEntry.response.content.mimeType, _omittedForTransport: true } },
            cache: {},
            timings: outEntry.timings,
          };
          entryBytes = byteLengthOf(outEntry) + 2;
        }
      }
      pageEntries.push(outEntry);
      pageBytes += entryBytes;
    }

    const hasMore = idx < matching.length;
    return {
      log: {
        version: '1.2',
        creator: {
          name: 'floorp-agent-native',
          version: '1.2.0',
        },
        entries: pageEntries,
      },
      pagination: {
        cursor,
        nextCursor: hasMore ? idx : null,
        hasMore,
        totalMatched: matching.length,
        pageBytes,
        maxBytes,
      },
    };
  }

  clear(filter = {}) {
    const allowedContainerIds = filter.allowedContainerIds ? new Set(filter.allowedContainerIds) : null;
    if (filter.tabId === undefined && filter.cookieStoreId === undefined && !allowedContainerIds) {
      const removed = this.#length;
      this.#entries = [];
      this.#head = 0;
      this.#totalBytes = 0;
      return { removed };
    }
    const kept = [];
    let removed = 0;
    let bytes = 0;
    for (let i = this.#head; i < this.#entries.length; i++) {
      const item = this.#entries[i];
      if (!item) continue;
      const inScope = !allowedContainerIds || allowedContainerIds.has(item.cookieStoreId);
      const matchesExplicit =
        (filter.tabId === undefined || item.tabId === filter.tabId)
        && (filter.cookieStoreId === undefined || item.cookieStoreId === filter.cookieStoreId);
      if (inScope && matchesExplicit) {
        removed++;
      } else {
        kept.push(item);
        bytes += item.bytes;
      }
    }
    this.#entries = kept;
    this.#head = 0;
    this.#totalBytes = bytes;
    return { removed };
  }

  stats() {
    return {
      currentEntries: this.#length,
      maxEntries: this.#maxEntries,
      currentBytes: this.#totalBytes,
      maxTotalBytes: this.#maxTotalBytes,
      maxBodyBytesPerEntry: this.#maxBodyBytesPerEntry,
      captureBodies: this.#captureBodies,
      recordedTotal: this.#recordedCount,
      evictedTotal: this.#evictedCount,
      utilizationPercent: Number(((this.#totalBytes / this.#maxTotalBytes) * 100).toFixed(2)),
    };
  }
}
