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

    const safeTabId = Number.isInteger(raw.tabId) && raw.tabId >= 0 && raw.tabId <= Number.MAX_SAFE_INTEGER
      ? raw.tabId
      : null;

    const entry = {
      startedDateTime,
      time: durationMs,
      _tabId: safeTabId,
      _cookieStoreId: String(raw.cookieStoreId ?? 'firefox-default').slice(0, 64),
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

    const buildEnvelope = (entries, nextIdx, measuredBytes) => ({
      log: {
        version: '1.2',
        creator: { name: 'floorp-agent-native', version: '1.2.0' },
        entries,
      },
      pagination: {
        cursor,
        nextCursor: nextIdx < matching.length ? nextIdx : null,
        hasMore: nextIdx < matching.length,
        totalMatched: matching.length,
        pageBytes: measuredBytes,
        maxBytes,
      },
    });

    const fixedTruncationMarker = (entry) => ({
      startedDateTime: String(entry.startedDateTime ?? '').slice(0, 32),
      time: Number.isFinite(entry.time) ? entry.time : 0,
      _tabId: Number.isInteger(entry._tabId) && entry._tabId >= 0 ? entry._tabId : null,
      _cookieStoreId: String(entry._cookieStoreId ?? 'firefox-default').slice(0, 64),
      _truncatedForTransport: true,
      _omittedForTransport: true,
      request: {
        method: String(entry.request?.method ?? 'GET').slice(0, 16),
        url: '[OMITTED_FOR_BUDGET]',
        httpVersion: 'HTTP/1.1',
        cookies: [],
        headers: [],
        queryString: [],
        headersSize: -1,
        bodySize: -1,
      },
      response: {
        status: Number.isFinite(entry.response?.status) ? entry.response.status : 0,
        statusText: '',
        httpVersion: 'HTTP/1.1',
        cookies: [],
        headers: [],
        content: {
          size: Number.isFinite(entry.response?.content?.size) ? entry.response.content.size : -1,
          mimeType: '',
          _truncatedForTransport: true,
          _omittedForTransport: true,
        },
        redirectURL: '',
        headersSize: -1,
        bodySize: -1,
      },
      cache: {},
      timings: { send: 0, wait: 0, receive: 0 },
    });

    // O(N) linear byte accounting: measure envelope overhead ONCE with worst-case integer widths
    const envelopeBaseBytes = byteLengthOf(buildEnvelope([], matching.length, maxBytes));
    const pageEntries = [];
    let runningBytes = envelopeBaseBytes;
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

      const sep = pageEntries.length > 0 ? 1 : 0; // JSON array comma separator
      let entryBytes = byteLengthOf(outEntry);
      if (pageEntries.length > 0 && runningBytes + sep + entryBytes > maxBytes) {
        break;
      }
      if (pageEntries.length === 0 && runningBytes + entryBytes > maxBytes) {
        // Attempt bounded body + metadata trim first (single O(1) measurement)
        const trimmed = {
          ...outEntry,
          request: {
            ...outEntry.request,
            url: String(outEntry.request?.url ?? '').slice(0, 256),
            ...(outEntry.request?.postData ? { postData: { mimeType: String(outEntry.request.postData.mimeType ?? '').slice(0, 128), text: '', _truncatedForTransport: true } } : {}),
          },
          response: {
            ...outEntry.response,
            content: {
              size: outEntry.response?.content?.size ?? -1,
              mimeType: String(outEntry.response?.content?.mimeType ?? '').slice(0, 128),
              _truncatedForTransport: true,
            },
          },
        };
        const trimmedBaseBytes = byteLengthOf(trimmed);
        const bodyRoom = maxBytes - runningBytes - trimmedBaseBytes - 32;
        if (bodyRoom > 64 && outEntry.response?.content?.text) {
          trimmed.response.content.text = truncateUtf8Safe(outEntry.response.content.text, bodyRoom).text;
          if (runningBytes + byteLengthOf(trimmed) > maxBytes) {
            delete trimmed.response.content.text;
            trimmed.response.content._omittedForTransport = true;
          }
        } else {
          trimmed.response.content._omittedForTransport = true;
        }
        const finalTrimBytes = byteLengthOf(trimmed);
        if (runningBytes + finalTrimBytes <= maxBytes) {
          outEntry = trimmed;
          entryBytes = finalTrimBytes;
        } else {
          outEntry = fixedTruncationMarker(outEntry);
          entryBytes = byteLengthOf(outEntry);
          if (runningBytes + entryBytes > maxBytes) {
            throw new RangeError(`HAR maxBytes (${maxBytes}) is too small for minimal truncation envelope (${runningBytes + entryBytes} bytes)`);
          }
        }
      }
      pageEntries.push(outEntry);
      runningBytes += sep + entryBytes;
    }

    const result = buildEnvelope(pageEntries, idx, 0);
    // Iterate until pageBytes converges exactly (handles any decimal digit-width crossing like 999 -> 1002)
    for (let pass = 0; pass < 4; pass++) {
      const measured = byteLengthOf(result);
      if (result.pagination.pageBytes === measured) break;
      result.pagination.pageBytes = measured;
    }
    return result;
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
