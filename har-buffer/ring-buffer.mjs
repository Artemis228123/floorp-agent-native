/**
 * Zero-Leak Bounded HAR 1.2 Ring Buffer.
 * Guarantees hard O(1)-amortized memory ceilings:
 *  - maxEntries cap (default 500)
 *  - maxTotalBytes cap (default 8 MiB)
 *  - maxBodyBytesPerEntry cap (default 32 KiB)
 * Oldest entries are deterministically evicted BEFORE memory exceeds configured ceilings.
 */

import { scrubHeadersForAudit } from '../protocol/capabilities.mjs';

function byteLengthOf(value) {
  return Buffer.byteLength(typeof value === 'string' ? value : JSON.stringify(value), 'utf8');
}

function truncateText(text, maxBytes) {
  if (!text) return { text: '', truncated: false, originalBytes: 0 };
  const buf = Buffer.from(String(text), 'utf8');
  if (buf.length <= maxBytes) {
    return { text: String(text), truncated: false, originalBytes: buf.length };
  }
  return {
    text: buf.subarray(0, maxBytes).toString('utf8'),
    truncated: true,
    originalBytes: buf.length,
  };
}

export class BoundedHarRingBuffer {
  #maxEntries;
  #maxTotalBytes;
  #maxBodyBytesPerEntry;
  #captureBodies;
  #entries = []; // { entry, bytes, tabId, cookieStoreId }
  #totalBytes = 0;
  #evictedCount = 0;
  #recordedCount = 0;

  constructor(options = {}) {
    this.#maxEntries = Math.max(1, Number(options.maxEntries ?? 500));
    this.#maxTotalBytes = Math.max(4096, Number(options.maxTotalBytes ?? 8 * 1024 * 1024));
    this.#maxBodyBytesPerEntry = Math.max(256, Number(options.maxBodyBytesPerEntry ?? 32 * 1024));
    this.#captureBodies = options.captureBodies ?? true;
  }

  configure(options = {}) {
    if (options.maxEntries !== undefined) this.#maxEntries = Math.max(1, Number(options.maxEntries));
    if (options.maxTotalBytes !== undefined) this.#maxTotalBytes = Math.max(4096, Number(options.maxTotalBytes));
    if (options.maxBodyBytesPerEntry !== undefined) this.#maxBodyBytesPerEntry = Math.max(256, Number(options.maxBodyBytesPerEntry));
    if (options.captureBodies !== undefined) this.#captureBodies = Boolean(options.captureBodies);
    this.#enforceLimits();
    return this.stats();
  }

  record(raw) {
    const startedDateTime = raw.startedDateTime ?? new Date().toISOString();
    const durationMs = Number.isFinite(raw.time) ? Number(raw.time) : 0;

    const reqBody = this.#captureBodies
      ? truncateText(raw.requestBody ?? '', this.#maxBodyBytesPerEntry)
      : { text: '', truncated: Boolean(raw.requestBody), originalBytes: byteLengthOf(raw.requestBody ?? '') };
    const resBody = this.#captureBodies
      ? truncateText(raw.responseBody ?? '', this.#maxBodyBytesPerEntry)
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

    const bytes = byteLengthOf(entry);
    this.#recordedCount++;

    // If a single entry alone exceeds maxTotalBytes, drop bodies to stay strictly under ceiling
    let finalEntry = entry;
    let finalBytes = bytes;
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
      this.#entries.length > this.#maxEntries
      || (this.#entries.length > 0 && this.#totalBytes > this.#maxTotalBytes)
    ) {
      const dropped = this.#entries.shift();
      if (dropped) {
        this.#totalBytes = Math.max(0, this.#totalBytes - dropped.bytes);
        this.#evictedCount++;
      }
    }
  }

  exportHar(filter = {}) {
    const tabId = filter.tabId ?? null;
    const cookieStoreId = filter.cookieStoreId ?? null;
    const scrubSecrets = Boolean(filter.scrubSecrets);

    const matched = this.#entries
      .filter(item => (tabId === null || item.tabId === tabId) && (cookieStoreId === null || item.cookieStoreId === cookieStoreId))
      .map(item => {
        if (!scrubSecrets) return item.entry;
        return {
          ...item.entry,
          request: {
            ...item.entry.request,
            cookies: [],
            headers: scrubHeadersForAudit(item.entry.request.headers),
          },
          response: {
            ...item.entry.response,
            cookies: [],
            headers: scrubHeadersForAudit(item.entry.response.headers),
          },
        };
      });

    return {
      log: {
        version: '1.2',
        creator: {
          name: 'floorp-agent-native',
          version: '0.1.0',
        },
        entries: matched,
      },
    };
  }

  clear(filter = {}) {
    if (filter.tabId === undefined && filter.cookieStoreId === undefined) {
      const removed = this.#entries.length;
      this.#entries = [];
      this.#totalBytes = 0;
      return { removed };
    }
    const kept = [];
    let removed = 0;
    let bytes = 0;
    for (const item of this.#entries) {
      const drop = (filter.tabId !== undefined && item.tabId === filter.tabId)
        || (filter.cookieStoreId !== undefined && item.cookieStoreId === filter.cookieStoreId);
      if (drop) removed++;
      else {
        kept.push(item);
        bytes += item.bytes;
      }
    }
    this.#entries = kept;
    this.#totalBytes = bytes;
    return { removed };
  }

  stats() {
    return {
      currentEntries: this.#entries.length,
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
