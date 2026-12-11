/* global browser */
'use strict';

/**
 * Gecko Agent-Native Background Runtime (Floorp & Firefox ESR).
 * Bridges Privileged Gecko APIs + Native Containers/Cookies/Streaming HAR
 * to the local Native Messaging Host Daemon AND the in-browser Agent Sidebar.
 *
 * Hardened Bounded-Memory & Real-Gecko Lifecycle Rules:
 *  - HAR streaming attaches in `onHeadersReceived` only for non-3xx textual responses,
 *    disconnects StreamFilter immediately upon hitting `maxBodyBytesPerEntry` or global budget,
 *    and coordinates finalization across `onCompleted` + `filter.onstop`/`onerror`.
 *  - `har.export` paginates under 850 KiB so replies never exceed Firefox's 1 MiB Native Messaging cap.
 *  - Every numeric limit uses `clampInt` so NaN/invalid inputs can never disable ceilings.
 *  - `connectNativeHost` captures the port reference per closure, routes sidebar agent replies cleanly,
 *    and resets backoff after healthy traffic.
 *  - `webNavigation.onCommitted` and `tabs.onRemoved` clear cached per-tab snapshots immediately.
 */

const NATIVE_HOST_NAME = 'floorp_agent_native';
const MAX_REPLY_BYTES = 900 * 1024; // Safety margin below Firefox's 1 MiB Native Messaging limit
const GLOBAL_INFLIGHT_CAPTURE_CAP = 4 * 1024 * 1024;
const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)$/i;
const TEXTUAL_MIME_RE = /^(?:text\/|application\/(?:json|javascript|xml|xhtml\+xml|x-www-form-urlencoded|graphql))/i;

const ACTION_ERROR_CODES = {
  STALE_REF: -32012,
  ELEMENT_OBSCURED: -32011,
  ELEMENT_NOT_ACTIONABLE: -32010,
  WAIT_TIMEOUT: -32013,
  INVALID_ACTION: -32602,
};

function decodeBase64PrefixBytes(base64Str, maxBytes = 65536) {
  if (typeof atob !== 'function' || !base64Str) return new Uint8Array(0);
  const maxChars = Math.min(base64Str.length, Math.ceil(maxBytes / 3) * 4);
  const aligned = maxChars - (maxChars % 4);
  if (aligned <= 0) return new Uint8Array(0);
  try {
    const bin = atob(base64Str.slice(0, aligned));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array(0);
  }
}

function parseImageDimensionsFromBase64(base64Str, format) {
  const bytes = decodeBase64PrefixBytes(base64Str, 65536);
  if (format === 'png') {
    if (bytes.length >= 24 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
      const width = ((bytes[16] << 24) | (bytes[17] << 16) | (bytes[18] << 8) | bytes[19]) >>> 0;
      const height = ((bytes[20] << 24) | (bytes[21] << 16) | (bytes[22] << 8) | bytes[23]) >>> 0;
      return { width, height };
    }
    return { width: null, height: null };
  }
  if (bytes.length >= 4 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let i = 2;
    while (i + 9 < bytes.length) {
      if (bytes[i] !== 0xff) { i++; continue; }
      while (i < bytes.length && bytes[i] === 0xff) i++;
      if (i >= bytes.length) break;
      const marker = bytes[i++];
      if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (i + 2 > bytes.length) break;
      const segLen = (bytes[i] << 8) | bytes[i + 1];
      if (segLen < 2 || i + segLen > bytes.length) break;
      if (
        (marker >= 0xc0 && marker <= 0xc3)
        || (marker >= 0xc5 && marker <= 0xc7)
        || (marker >= 0xc9 && marker <= 0xcb)
        || (marker >= 0xcd && marker <= 0xcf)
      ) {
        const height = (bytes[i + 3] << 8) | bytes[i + 4];
        const width = (bytes[i + 5] << 8) | bytes[i + 6];
        return { width, height };
      }
      i += segLen;
    }
  }
  return { width: null, height: null };
}

function parseFiniteFloat(val, fallback, min, max, name) {
  if (val === undefined) return fallback;
  if (val === null || val === '' || typeof val === 'boolean') {
    throw new RangeError(`Expected finite number for ${name}`);
  }
  const n = Number(val);
  if (!Number.isFinite(n)) {
    throw new RangeError(`Expected finite number for ${name}, got ${String(val)}`);
  }
  return Math.min(max, Math.max(min, n));
}

async function captureBoundedTabScreenshot(params = {}) {
  const tabMeta = await browser.tabs.get(params.tabId);
  if (!tabMeta) throw new Error(`Tab ${params.tabId} not found`);
  if (tabMeta.discarded) {
    throw new Error(`Tab ${params.tabId} is discarded/hibernated; navigate or wake it before taking a screenshot`);
  }
  if (typeof browser.tabs.captureTab !== 'function') {
    throw new Error('browser.tabs.captureTab is unavailable in this Gecko runtime');
  }
  const rawFormat = params.format === undefined ? 'jpeg' : String(params.format).toLowerCase();
  if (rawFormat !== 'jpeg' && rawFormat !== 'png') {
    throw new RangeError(`Unsupported screenshot format "${rawFormat}" (expected "jpeg" or "png")`);
  }
  const requestedQuality = clampInt(params.quality, 80, 10, 100);
  const requestedScale = parseFiniteFloat(params.scale, 1, 0.25, 2.0, 'scale');
  const maxBytes = clampInt(params.maxBytes, 780 * 1024, 16 * 1024, 820 * 1024);
  const fullPage = Boolean(params.fullPage);
  const allowFormatFallback = params.allowFormatFallback !== false;

  let rect = null;
  if (params.rect !== undefined) {
    if (!params.rect || typeof params.rect !== 'object' || Array.isArray(params.rect)) {
      throw new RangeError('Screenshot rect must be an object { x, y, width, height }');
    }
    rect = {
      x: clampInt(params.rect.x, 0, 0, 32_000),
      y: clampInt(params.rect.y, 0, 0, 32_000),
      width: clampInt(params.rect.width, 0, 1, 8192),
      height: clampInt(params.rect.height, 0, 1, 8192),
    };
  } else if (fullPage) {
    const metrics = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:ViewportMetrics', {}).catch(() => null);
    if (metrics && metrics.scrollWidth > 0 && metrics.scrollHeight > 0) {
      rect = {
        x: 0,
        y: 0,
        width: Math.min(4096, Math.max(1, metrics.scrollWidth)),
        height: Math.min(8192, Math.max(1, metrics.scrollHeight)),
      };
    }
  }

  const attempts = [];
  if (rawFormat === 'jpeg') {
    attempts.push(
      { format: 'jpeg', quality: requestedQuality, scale: requestedScale },
      { format: 'jpeg', quality: Math.min(requestedQuality, 65), scale: Math.min(requestedScale, 0.8) },
      { format: 'jpeg', quality: Math.min(requestedQuality, 50), scale: Math.min(requestedScale, 0.6) },
      { format: 'jpeg', quality: Math.min(requestedQuality, 35), scale: Math.min(requestedScale, 0.4) },
    );
  } else {
    attempts.push(
      { format: 'png', quality: undefined, scale: requestedScale },
      { format: 'png', quality: undefined, scale: Math.min(requestedScale, 0.7) },
      { format: 'png', quality: undefined, scale: Math.min(requestedScale, 0.45) },
    );
    if (allowFormatFallback) {
      attempts.push(
        { format: 'jpeg', quality: 75, scale: Math.min(requestedScale, 0.75) },
        { format: 'jpeg', quality: 50, scale: Math.min(requestedScale, 0.5) },
      );
    }
  }

  let best = null;
  for (let i = 0; i < attempts.length; i++) {
    const step = attempts[i];
    const captureOpts = {
      format: step.format,
      ...(step.format === 'jpeg' ? { quality: step.quality } : {}),
      ...(step.scale !== 1 ? { scale: step.scale } : {}),
      ...(rect ? { rect } : {}),
    };
    const dataUrl = await browser.tabs.captureTab(params.tabId, captureOpts);
    const match = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=]+)$/.exec(String(dataUrl ?? ''));
    if (!match) {
      throw new Error('browser.tabs.captureTab returned an unexpected data URL');
    }
    const mimeType = match[1];
    const b64 = match[2];
    const base64Bytes = b64.length;
    const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
    const rawBytes = Math.max(0, Math.floor((base64Bytes * 3) / 4) - pad);
    best = {
      format: mimeType === 'image/png' ? 'png' : 'jpeg',
      mimeType,
      data: b64,
      bytes: rawBytes,
      base64Bytes,
      scale: step.scale,
      quality: step.format === 'jpeg' ? step.quality : null,
      downscaled: i > 0,
    };
    if (base64Bytes <= maxBytes) break;
  }

  if (!best || best.base64Bytes > maxBytes) {
    throw new Error(`Captured screenshot (${best?.base64Bytes ?? 0}B base64) exceeds transport budget (${maxBytes}B); pass a smaller rect or scale.`);
  }
  const dims = parseImageDimensionsFromBase64(best.data, best.format);
  return {
    mode: 'screenshot',
    tabId: params.tabId,
    url: tabMeta.url ?? '',
    title: tabMeta.title ?? '',
    ...(tabMeta.cookieStoreId ? { cookieStoreId: tabMeta.cookieStoreId } : {}),
    format: best.format,
    mimeType: best.mimeType,
    encoding: 'base64',
    data: best.data,
    bytes: best.bytes,
    base64Bytes: best.base64Bytes,
    width: dims.width,
    height: dims.height,
    scale: best.scale,
    ...(best.quality !== null ? { quality: best.quality } : {}),
    fullPage,
    clipped: Boolean(rect),
    downscaled: best.downscaled,
  };
}

function clampInt(val, fallback, min, max) {
  if (val === undefined) return fallback;
  if (val === null || val === '' || typeof val === 'boolean') {
    throw new RangeError('Expected finite integer parameter');
  }
  const n = Number(val);
  if (!Number.isFinite(n)) {
    throw new RangeError(`Expected finite integer, got ${String(val)}`);
  }
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

const harState = {
  maxEntries: 500,
  maxTotalBytes: 8 * 1024 * 1024,
  maxBodyBytesPerEntry: 32 * 1024,
  captureBodies: true,
  entries: [],
  head: 0,
  totalBytes: 0,
  evicted: 0,
  inflight: new Map(), // requestId -> rec
  inflightCaptureBytes: 0,
};

const tabSnapshots = new Map(); // tabId -> lastSnapshot
const tabLastActivity = new Map(); // tabId -> timestamp
const activeNavWaiters = new Map(); // tabId -> { seq, cancel }
let nextNavWaitSeq = 1;
const prefSnapshots = new Map(); // snapshotId -> [{ name, type, value, hasUserValue, isLocked }]
let nextPrefSnapId = 1;
const memoryBudget = { maxActiveAgentTabs: 12, idleDiscardMs: 10 * 60_000 };

let nativePort = null;
let reconnectTimer = null;
let reconnectDelayMs = 1000;
const pendingSidebarCalls = new Map(); // id -> { resolve, timer }

function scrubHeaders(headers) {
  return (headers ?? []).map(h => {
    const name = String(h?.name ?? '');
    const value = String(h?.value ?? '');
    return SENSITIVE_HEADER_RE.test(name) ? { name, value: `[REDACTED:${value.length}B]` } : { name, value };
  });
}

function harCount() {
  return harState.entries.length - harState.head;
}

function enforceHarCeilings() {
  while (
    harCount() > harState.maxEntries
    || (harCount() > 0 && harState.totalBytes > harState.maxTotalBytes)
  ) {
    const dropped = harState.entries[harState.head];
    harState.entries[harState.head] = undefined;
    harState.head++;
    if (dropped) {
      harState.totalBytes = Math.max(0, harState.totalBytes - dropped.bytes);
      harState.evicted++;
    }
  }
  if (harState.head > 64 && harState.head * 2 >= harState.entries.length) {
    harState.entries = harState.entries.slice(harState.head);
    harState.head = 0;
  }
}

function pushHarEntry(entry) {
  const safeTabId = Number.isSafeInteger(entry._tabId) && entry._tabId >= 0 ? entry._tabId : null;
  const safeStoreId = String(entry._cookieStoreId ?? 'firefox-default').slice(0, 64);
  const normalized = { ...entry, _tabId: safeTabId, _cookieStoreId: safeStoreId };
  const bytes = new TextEncoder().encode(JSON.stringify(normalized)).length;
  harState.entries.push({ entry: normalized, bytes, tabId: safeTabId, cookieStoreId: safeStoreId });
  harState.totalBytes += bytes;
  enforceHarCeilings();
}

function releaseInflightCapture(rec) {
  if (!rec) return;
  if (rec.bodyBytes > 0) {
    harState.inflightCaptureBytes = Math.max(0, harState.inflightCaptureBytes - rec.bodyBytes);
  }
  rec.bodyChunks = [];
  rec.bodyBytes = 0;
  if (rec.filter) {
    const f = rec.filter;
    rec.filter = null;
    try { f.disconnect(); } catch {}
  }
}

function buildCookieUrl(params) {
  if (typeof params.url === 'string' && params.url.trim()) return params.url;
  const host = String(params.domain ?? '').replace(/^\./, '');
  if (!host) throw new Error('Cookie operation requires url or domain');
  const proto = params.secure === false ? 'http' : 'https';
  const pathName = typeof params.path === 'string' && params.path.startsWith('/') ? params.path : '/';
  return `${proto}://${host}${pathName}`;
}

function truncateUtf8Safe(input, maxBytes) {
  if (!input || maxBytes <= 0) return '';
  const str = String(input);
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
  return str.slice(0, endIdx);
}

function estimateTokensBg(text) {
  if (!text) return 0;
  return Math.max(1, Math.ceil(String(text).length / 4));
}

function urlOriginPathBg(rawUrl) {
  if (!rawUrl) return '';
  try {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`;
  } catch {
    return rawUrl.split('#')[0];
  }
}

function formatNodeCompactBg(n) {
  const flags = [];
  if (n.disabled) flags.push('disabled');
  if (n.hidden) flags.push('hidden');
  if (n.obscuredBy) flags.push(`obscured:${n.obscuredBy}`);
  if (n.checked) flags.push('checked');
  if (n.redacted) flags.push('password:redacted');
  else if (n.value) flags.push(`val="${n.value}"`);
  if (n.href) flags.push(`href="${n.href}"`);
  return `${n.ref} ${n.role} "${n.label}"${flags.length ? ` [${flags.join(', ')}]` : ''}`;
}

function computeLiveDiff(prev, next) {
  const urlChanged = Boolean(prev?.url && next?.url && urlOriginPathBg(prev.url) !== urlOriginPathBg(next.url));
  const prevGate = Boolean(prev?.humanGate?.detected);
  const nextGate = Boolean(next?.humanGate?.detected);
  const humanGateChanged = prev ? prevGate !== nextGate : nextGate;
  const fullTokens = estimateTokensBg(next.text);

  if (!prev || urlChanged) {
    return {
      mode: 'diff',
      fullReset: true,
      resetReason: urlChanged ? 'url_changed' : 'initial_snapshot',
      fromVersion: prev?.snapshotVersion ?? null,
      toVersion: next.snapshotVersion,
      humanGateChanged,
      humanGate: next.humanGate ?? { detected: false, reason: null },
      added: next.nodes,
      changed: [],
      removed: [],
      reindexed: [],
      text: next.text,
      tokenSavingsVsFull: {
        fullTokens,
        diffTokens: fullTokens,
        tokenDelta: 0,
        reductionPercent: 0,
      },
    };
  }

  const stableKey = (n) => `${n.role}|${n.label}|${n.name ?? ''}|${n.href ?? ''}`;
  const fp = (n) => JSON.stringify([n.role, n.label, n.redacted ? '[redacted]' : (n.value ?? ''), n.href ?? '', Boolean(n.disabled), Boolean(n.hidden), Boolean(n.checked), n.obscuredBy ?? '']);

  const prevQueues = new Map();
  for (const n of prev.nodes) {
    const k = stableKey(n);
    const q = prevQueues.get(k);
    if (q) q.push(n);
    else prevQueues.set(k, [n]);
  }

  const added = [];
  const changed = [];
  const reindexed = [];
  const unmatchedNext = [];

  for (const nextNode of next.nodes) {
    const q = prevQueues.get(stableKey(nextNode));
    if (q && q.length > 0) {
      const prevNode = q.shift();
      if (fp(prevNode) !== fp(nextNode)) {
        changed.push({ before: prevNode, after: nextNode });
      } else if (prevNode.ref !== nextNode.ref) {
        reindexed.push({ from: prevNode.ref, to: nextNode.ref, label: nextNode.label });
      }
    } else {
      unmatchedNext.push(nextNode);
    }
  }

  const leftoverPrevByRef = new Map();
  for (const q of prevQueues.values()) {
    for (const prevNode of q) leftoverPrevByRef.set(prevNode.ref, prevNode);
  }
  for (const nextNode of unmatchedNext) {
    const sameRefPrev = leftoverPrevByRef.get(nextNode.ref);
    if (sameRefPrev && sameRefPrev.role === nextNode.role) {
      leftoverPrevByRef.delete(nextNode.ref);
      changed.push({ before: sameRefPrev, after: nextNode });
    } else {
      added.push(nextNode);
    }
  }
  const removed = [...leftoverPrevByRef.values()];

  const lines = [`diff v${prev.snapshotVersion} -> v${next.snapshotVersion} (${next.url || 'local'})`];
  if (prev.title !== next.title) lines.push(`~ title: "${next.title}"`);
  if (humanGateChanged) lines.push(nextGate ? '+ ! human_gate_detected: handoff required' : '- ! human_gate_cleared');
  for (const n of added) lines.push(`+ ${formatNodeCompactBg(n)}`);
  for (const c of changed) lines.push(`~ ${formatNodeCompactBg(c.after)}`);
  for (const n of removed) lines.push(`- ${n.ref} ${n.role} "${n.label}"`);
  if (reindexed.length > 0) lines.push(`# reindexed: ${reindexed.map(r => `${r.from}->${r.to}`).join(', ')}`);
  if (lines.length === 1) lines.push('= no interactive changes');
  const text = lines.join('\n');
  const diffTokens = estimateTokensBg(text);
  return {
    mode: 'diff',
    fullReset: false,
    resetReason: null,
    fromVersion: prev.snapshotVersion,
    toVersion: next.snapshotVersion,
    humanGateChanged,
    humanGate: next.humanGate ?? { detected: false, reason: null },
    added,
    changed,
    removed,
    reindexed,
    text,
    tokenSavingsVsFull: {
      fullTokens,
      diffTokens,
      tokenDelta: diffTokens - fullTokens,
      reductionPercent: fullTokens > 0 ? Number((Math.max(0, fullTokens - diffTokens) / fullTokens * 100).toFixed(2)) : 0,
    },
  };
}

function tryFinalizeRequest(rec) {
  if (!rec || rec.finalized) return;
  if (!rec.httpDone || !rec.filterDone) return;
  rec.finalized = true;
  if (rec.finalizeTimer) {
    clearTimeout(rec.finalizeTimer);
    rec.finalizeTimer = null;
  }
  harState.inflight.delete(rec.requestId);

  const capturedBytes = rec.capturedBytes;
  let bodyText = '';
  if (rec.bodyChunks.length > 0 && !rec.filterErrored) {
    const merged = new Uint8Array(rec.bodyBytes);
    let offset = 0;
    for (const part of rec.bodyChunks) {
      merged.set(part, offset);
      offset += part.byteLength;
    }
    bodyText = new TextDecoder('utf-8', { fatal: false }).decode(merged);
  }
  releaseInflightCapture(rec);

  // Only treat capturedBytes as exact total size when StreamFilter reached clean onstop without truncation/error/timeout/skip!
  const captureIncomplete = Boolean(
    rec.filterErrored
    || rec.filterTimedOut
    || rec.filterAttachFailed
    || rec.filterSkipped
    || !rec.filterAttached
    || !rec.filterCompletedCleanly
    || rec.bodyTruncated,
  );
  const exactSizeKnown = Boolean(
    rec.filterAttached
    && rec.filterCompletedCleanly
    && !rec.bodyTruncated
    && !rec.filterErrored
    && !rec.filterTimedOut
    && !rec.filterAttachFailed,
  );
  const knownTotalSize = exactSizeKnown
    ? capturedBytes
    : (rec.contentLengthHeader !== null ? rec.contentLengthHeader : -1);
  const sizeUnknown = knownTotalSize === -1;

  pushHarEntry({
    startedDateTime: rec.startedDateTime,
    time: Math.max(0, Number(((rec.endMs ?? Date.now()) - rec.startMs).toFixed(2))),
    _tabId: rec.tabId,
    _cookieStoreId: rec.cookieStoreId,
    request: {
      method: rec.method,
      url: rec.url,
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: rec.requestHeaders,
      queryString: [],
      headersSize: -1,
      bodySize: -1,
    },
    response: {
      status: rec.statusCode ?? 0,
      statusText: rec.statusLine ?? '',
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: rec.responseHeaders ?? [],
      content: {
        size: knownTotalSize,
        mimeType: rec.mimeType ?? '',
        ...(bodyText ? { text: bodyText } : {}),
        ...(rec.bodyTruncated ? { _truncated: true } : {}),
        ...(captureIncomplete ? { _captureIncomplete: true } : {}),
        ...(sizeUnknown || rec.bodyTruncated || captureIncomplete || capturedBytes > 0 ? { _capturedBytes: capturedBytes } : {}),
        ...(sizeUnknown ? { _sizeUnknown: true } : {}),
      },
      redirectURL: rec.redirectURL,
      headersSize: -1,
      bodySize: knownTotalSize,
    },
    cache: {},
    timings: { send: 0, wait: Math.max(0, (rec.endMs ?? Date.now()) - rec.startMs), receive: 0 },
  });
}

// Track requests; disconnect & clean evicted inflight filters cleanly
browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (harState.inflight.has(details.requestId)) {
      // Redirect re-entered same requestId — keep existing start record, update URL
      const existing = harState.inflight.get(details.requestId);
      existing.url = details.url;
      return;
    }
    if (harState.inflight.size >= 1000) {
      const oldestKey = harState.inflight.keys().next().value;
      if (oldestKey) {
        const evictedRec = harState.inflight.get(oldestKey);
        harState.inflight.delete(oldestKey);
        releaseInflightCapture(evictedRec);
      }
    }
    harState.inflight.set(details.requestId, {
      requestId: details.requestId,
      startedDateTime: new Date(details.timeStamp).toISOString(),
      startMs: details.timeStamp,
      endMs: null,
      method: details.method,
      url: details.url,
      tabId: Number.isSafeInteger(details.tabId) && details.tabId >= 0 ? details.tabId : null,
      cookieStoreId: String(details.cookieStoreId ?? 'firefox-default').slice(0, 64),
      requestHeaders: [],
      responseHeaders: [],
      redirectURL: '',
      statusCode: 0,
      statusLine: '',
      mimeType: '',
      bodyChunks: [],
      bodyBytes: 0,
      capturedBytes: 0,
      bodyOriginalBytes: 0,
      bodyTruncated: false,
      filterAttached: false,
      filterSkipped: false,
      filterAttachFailed: false,
      filterCompletedCleanly: false,
      filterErrored: false,
      filterTimedOut: false,
      contentLengthHeader: null,
      filter: null,
      httpDone: false,
      filterDone: true,
      finalized: false,
      finalizeTimer: null,
    });
  },
  { urls: ['<all_urls>'] },
);

browser.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
    const rec = harState.inflight.get(details.requestId);
    if (rec && Array.isArray(details.requestHeaders)) {
      rec.requestHeaders = details.requestHeaders.map(h => ({ name: h.name, value: h.value ?? '' }));
    }
  },
  { urls: ['<all_urls>'] },
  ['requestHeaders'],
);

browser.webRequest.onBeforeRedirect.addListener(
  (details) => {
    const rec = harState.inflight.get(details.requestId);
    if (rec && details.redirectUrl) {
      rec.redirectURL = details.redirectUrl;
    }
  },
  { urls: ['<all_urls>'] },
);

// Attach StreamFilter ONLY on non-3xx textual responses, and disconnect immediately at cap!
browser.webRequest.onHeadersReceived.addListener(
  (details) => {
    const rec = harState.inflight.get(details.requestId);
    if (!rec || rec.filter) return;
    if (details.statusCode >= 300 && details.statusCode < 400) return;
    const headers = details.responseHeaders ?? [];
    const ct = headers.find(h => h.name.toLowerCase() === 'content-type')?.value ?? '';
    const clRaw = headers.find(h => h.name.toLowerCase() === 'content-length')?.value;
    if (typeof clRaw === 'string') {
      const trimmedCl = clRaw.trim();
      if (/^\d+$/.test(trimmedCl)) {
        const parsedCl = Number(trimmedCl);
        if (Number.isSafeInteger(parsedCl) && parsedCl >= 0) {
          rec.contentLengthHeader = parsedCl;
        }
      }
    }
    rec.mimeType = ct;
    if (!harState.captureBodies || !TEXTUAL_MIME_RE.test(ct) || harState.inflightCaptureBytes >= GLOBAL_INFLIGHT_CAPTURE_CAP || typeof browser.webRequest.filterResponseData !== 'function' || !/^https?:/i.test(details.url)) {
      rec.filterSkipped = true;
      return;
    }

    try {
      const filter = browser.webRequest.filterResponseData(details.requestId);
      rec.filter = filter;
      rec.filterAttached = true;
      rec.filterDone = false;
      filter.ondata = (event) => {
        const chunk = new Uint8Array(event.data);
        rec.bodyOriginalBytes += chunk.byteLength;
        const room = Math.min(
          harState.maxBodyBytesPerEntry - rec.bodyBytes,
          GLOBAL_INFLIGHT_CAPTURE_CAP - harState.inflightCaptureBytes,
        );
        if (room > 0) {
          const take = chunk.byteLength <= room ? chunk : chunk.slice(0, room);
          rec.bodyChunks.push(take);
          rec.bodyBytes += take.byteLength;
          rec.capturedBytes += take.byteLength;
          harState.inflightCaptureBytes += take.byteLength;
          if (chunk.byteLength > room) rec.bodyTruncated = true;
        } else {
          rec.bodyTruncated = true;
        }
        filter.write(event.data);
        // Disconnect immediately once cap reached so giant downloads/SSE streams bypass JS completely!
        if (rec.bodyBytes >= harState.maxBodyBytesPerEntry || harState.inflightCaptureBytes >= GLOBAL_INFLIGHT_CAPTURE_CAP) {
          rec.bodyTruncated = true;
          rec.filter = null;
          rec.filterDone = true;
          try { filter.disconnect(); } catch {}
          tryFinalizeRequest(rec);
        }
      };
      filter.onstop = () => {
        rec.filter = null;
        if (!rec.bodyTruncated && !rec.filterErrored && !rec.filterTimedOut) {
          rec.filterCompletedCleanly = true;
        }
        rec.filterDone = true;
        try { filter.close(); } catch {}
        tryFinalizeRequest(rec);
      };
      filter.onerror = () => {
        rec.filterErrored = true;
        releaseInflightCapture(rec);
        rec.filterDone = true;
        tryFinalizeRequest(rec);
      };
    } catch {
      rec.filterAttachFailed = true;
      rec.filterDone = true;
    }
  },
  { urls: ['<all_urls>'] },
  ['blocking', 'responseHeaders'],
);

function markHttpFinished(details, statusOverride = 0) {
  const rec = harState.inflight.get(details.requestId);
  if (!rec) return;
  rec.endMs = details.timeStamp;
  rec.statusCode = details.statusCode ?? statusOverride;
  rec.statusLine = details.statusLine ?? '';
  if (Array.isArray(details.responseHeaders)) {
    rec.responseHeaders = details.responseHeaders.map(h => ({ name: h.name, value: h.value ?? '' }));
  }
  rec.httpDone = true;
  if (!rec.filterDone && !rec.finalizeTimer) {
    rec.finalizeTimer = setTimeout(() => {
      rec.filterTimedOut = true;
      releaseInflightCapture(rec);
      rec.filterDone = true;
      tryFinalizeRequest(rec);
    }, 5000);
  }
  tryFinalizeRequest(rec);
}

browser.webRequest.onCompleted.addListener((d) => markHttpFinished(d), { urls: ['<all_urls>'] }, ['responseHeaders']);
browser.webRequest.onErrorOccurred.addListener((d) => markHttpFinished(d, 0), { urls: ['<all_urls>'] });

// Bounded-memory tab & navigation hygiene
browser.tabs.onRemoved.addListener((tabId) => {
  tabSnapshots.delete(tabId);
  tabLastActivity.delete(tabId);
});

browser.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0) {
    tabSnapshots.delete(details.tabId);
  }
});

async function enforceMaxActiveTabs(protectedTabId) {
  const tabs = await browser.tabs.query({});
  const loaded = tabs
    .filter(t => !t.discarded && !t.active && t.id !== protectedTabId && tabLastActivity.has(t.id))
    .sort((a, b) => (tabLastActivity.get(a.id) ?? 0) - (tabLastActivity.get(b.id) ?? 0));
  const excess = (loaded.length + 1) - memoryBudget.maxActiveAgentTabs;
  for (let i = 0; i < excess; i++) {
    const victim = loaded[i];
    if (!victim) break;
    await browser.tabs.discard(victim.id).catch(() => browser.agentNative.discardTab(victim.id).catch(() => {}));
    tabSnapshots.delete(victim.id);
    tabLastActivity.delete(victim.id);
  }
}

async function handleRpc(req) {
  const { id, method, params = {} } = req;
  try {
    let result;
    switch (method) {
      case 'system.health': {
        const info = typeof browser.agentNative?.getBrowserInfo === 'function'
          ? await browser.agentNative.getBrowserInfo().catch(() => null)
          : null;
        result = {
          ok: true,
          protocolVersion: '1.3.0',
          engine: 'gecko-native-addon',
          devToolsAttached: false,
          cdpAttached: false,
          nativeConnected: Boolean(nativePort),
          ...(info ? {
            browserName: info.name,
            browserVersion: info.version,
            platformVersion: info.platformVersion,
            launchNonce: info.launchNonce,
          } : {}),
        };
        break;
      }
      case 'system.memoryStats': {
        const [geckoMem, tabs] = await Promise.all([
          browser.agentNative.getMemorySummary(),
          browser.tabs.query({}),
        ]);
        const discardedCount = tabs.filter(t => t.discarded).length;
        const activeRefCount = [...tabSnapshots.values()].reduce((acc, s) => acc + (s?.nodes?.length ?? 0), 0);
        result = {
          gecko: geckoMem,
          tabsTotal: tabs.length,
          tabsDiscarded: discardedCount,
          maxActiveTabs: memoryBudget.maxActiveAgentTabs,
          cachedSnapshots: tabSnapshots.size,
          activeRefCount,
          inflightRequests: harState.inflight.size,
          har: {
            currentEntries: harCount(),
            maxEntries: harState.maxEntries,
            currentBytes: harState.totalBytes,
            maxTotalBytes: harState.maxTotalBytes,
            maxBodyBytesPerEntry: harState.maxBodyBytesPerEntry,
            captureBodies: harState.captureBodies,
            evictedTotal: harState.evicted,
            utilizationPercent: Number(((harState.totalBytes / harState.maxTotalBytes) * 100).toFixed(2)),
          },
        };
        break;
      }
      case 'system.hibernateIdleTabs': {
        const idleMs = clampInt(params.idleMs, memoryBudget.idleDiscardMs, 0, 86_400_000);
        const cutoff = Date.now() - idleMs;
        const tabs = await browser.tabs.query({});
        const tabMap = new Map(tabs.map(t => [t.id, t]));
        const discarded = [];
        for (const [tabId, lastSeen] of [...tabLastActivity.entries()]) {
          const tab = tabMap.get(tabId);
          if (!tab) {
            tabLastActivity.delete(tabId);
            tabSnapshots.delete(tabId);
            continue;
          }
          if (!tab.active && !tab.discarded && lastSeen <= cutoff) {
            await browser.tabs.discard(tabId).catch(() => browser.agentNative.discardTab(tabId).catch(() => {}));
            tabSnapshots.delete(tabId);
            tabLastActivity.delete(tabId);
            discarded.push(tabId);
          }
        }
        result = { discarded };
        break;
      }
      case 'tabs.list': {
        const tabs = await browser.tabs.query({});
        result = tabs.map(t => ({
          tabId: t.id,
          windowId: t.windowId,
          url: t.url,
          title: t.title,
          active: t.active,
          discarded: t.discarded,
          cookieStoreId: t.cookieStoreId,
        }));
        break;
      }
      case 'tabs.open': {
        const targetUrl = params.url ?? 'about:blank';
        const isHttp = /^https?:\/\//i.test(String(targetUrl));
        const waitUntil = params.waitUntil ?? (isHttp ? 'load' : 'commit');
        const needsNavTrack = isHttp && waitUntil !== 'commit';
        // When tracking load readiness, create an about:blank tab and wait for its own
        // webNavigation.onCompleted('about:blank') BEFORE attaching createTabReadyWaiter + tabs.update
        // so the initial blank document never races Gecko Fission's target navigation!
        const blankTracker = needsNavTrack ? startInitialBlankTracker() : null;
        let tab;
        try {
          tab = await browser.tabs.create({
            url: needsNavTrack ? 'about:blank' : targetUrl,
            active: Boolean(params.active ?? false),
            ...(params.cookieStoreId ? { cookieStoreId: params.cookieStoreId } : {}),
          });
        } catch (createErr) {
          blankTracker?.dispose();
          throw createErr;
        }
        tabLastActivity.set(tab.id, Date.now());
        await enforceMaxActiveTabs(tab.id);
        let loadState = { loaded: true, status: 'commit' };
        if (needsNavTrack) {
          const blankRes = await blankTracker.waitForTab(tab.id);
          if (!blankRes.ready) {
            loadState = { loaded: false, status: blankRes.status };
          } else {
            const waiter = createTabReadyWaiter(tab.id, targetUrl, waitUntil, params.timeoutMs);
            try {
              await browser.tabs.update(tab.id, { url: targetUrl });
            } catch (openNavErr) {
              waiter.cancel('update_failed');
              throw openNavErr;
            }
            loadState = await waiter.promise;
          }
        }
        const finalTab = await browser.tabs.get(tab.id).catch(() => tab);
        result = {
          tabId: tab.id,
          windowId: finalTab.windowId,
          url: finalTab.url ?? targetUrl,
          cookieStoreId: finalTab.cookieStoreId,
          active: finalTab.active,
          backgroundMode: !finalTab.active,
          loadStatus: loadState.status,
        };
        break;
      }
      case 'tabs.openBackgroundWindow': {
        const targetUrl = params.url ?? 'about:blank';
        const isHttp = /^https?:\/\//i.test(String(targetUrl));
        const waitUntil = params.waitUntil ?? (isHttp ? 'load' : 'commit');
        const needsNavTrack = isHttp && waitUntil !== 'commit';
        const prevWin = await browser.windows.getLastFocused().catch(() => null);
        const blankTracker = needsNavTrack ? startInitialBlankTracker() : null;
        let win;
        try {
          win = await browser.windows.create({
            url: needsNavTrack ? 'about:blank' : targetUrl,
            ...(params.cookieStoreId ? { cookieStoreId: params.cookieStoreId } : {}),
          });
        } catch (winCreateErr) {
          blankTracker?.dispose();
          throw winCreateErr;
        }
        const updated = await browser.windows.update(win.id, { state: 'minimized' }).catch(() => win);
        if (prevWin?.id && prevWin.id !== win.id) {
          await browser.windows.update(prevWin.id, { focused: true }).catch(() => {});
        }
        const firstTab = win.tabs?.[0];
        let winLoadState = { loaded: true, status: 'commit' };
        if (firstTab?.id !== undefined) {
          tabLastActivity.set(firstTab.id, Date.now());
          if (needsNavTrack) {
            const blankRes = await blankTracker.waitForTab(firstTab.id);
            if (!blankRes.ready) {
              winLoadState = { loaded: false, status: blankRes.status };
            } else {
              const waiter = createTabReadyWaiter(firstTab.id, targetUrl, waitUntil, params.timeoutMs);
              try {
                await browser.tabs.update(firstTab.id, { url: targetUrl });
              } catch (winNavErr) {
                waiter.cancel('update_failed');
                throw winNavErr;
              }
              winLoadState = await waiter.promise;
            }
          }
        } else {
          blankTracker?.dispose();
        }
        result = {
          windowId: win.id,
          tabId: firstTab?.id ?? null,
          cookieStoreId: firstTab?.cookieStoreId ?? 'firefox-default',
          minimized: updated.state === 'minimized',
          focused: Boolean(updated.focused),
          loadStatus: winLoadState.status,
        };
        break;
      }
      case 'tabs.close':
        await browser.tabs.remove(params.tabId);
        result = { closed: true, tabId: params.tabId };
        break;
      case 'tabs.navigate': {
        tabSnapshots.delete(params.tabId);
        const waitUntil = params.waitUntil ?? (/^https?:\/\//i.test(String(params.url ?? '')) ? 'load' : 'commit');
        const beforeTab = await browser.tabs.get(params.tabId).catch(() => null);
        let isSameDocHashOnly = false;
        try {
          if (beforeTab?.url && params.url) {
            const u1 = new URL(beforeTab.url);
            const u2 = new URL(params.url);
            isSameDocHashOnly = u1.origin === u2.origin && u1.pathname === u2.pathname && u1.search === u2.search && u1.hash !== u2.hash;
          }
        } catch {}
        const waiter = isSameDocHashOnly
          ? (cancelActiveNavWaiter(params.tabId, 'superseded'), { promise: Promise.resolve({ loaded: true, status: 'commit' }), cancel() {} })
          : createTabReadyWaiter(params.tabId, params.url, waitUntil, params.timeoutMs);
        let updatedTab;
        try {
          updatedTab = await browser.tabs.update(params.tabId, { url: params.url });
        } catch (navUpdateErr) {
          waiter.cancel('update_failed');
          throw navUpdateErr;
        }
        const loadState = await waiter.promise;
        const finalTab = await browser.tabs.get(params.tabId).catch(() => updatedTab);
        tabLastActivity.set(params.tabId, Date.now());
        result = {
          tabId: params.tabId,
          url: finalTab?.url ?? params.url,
          loadStatus: loadState.status,
          ...(finalTab?.cookieStoreId ? { cookieStoreId: finalTab.cookieStoreId } : {}),
        };
        break;
      }
      case 'tabs.handoffHuman':
        result = await browser.agentNative.surfaceTabForHuman(params.tabId, params.reason);
        break;
      case 'page.read': {
        const tabMeta = await browser.tabs.get(params.tabId).catch(() => null);
        if (params.passive) {
          if (!tabMeta || tabMeta.discarded) {
            result = { mode: 'read', tabId: params.tabId, unavailable: true, discarded: Boolean(tabMeta?.discarded), markdown: '(Tab is discarded/hibernated)', savings: null };
            break;
          }
          const readRes = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Read', params);
          result = { ...readRes, ...(tabMeta.cookieStoreId ? { cookieStoreId: tabMeta.cookieStoreId } : {}) };
          break;
        }
        tabLastActivity.set(params.tabId, Date.now());
        const readRes = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Read', params);
        result = { ...readRes, ...(tabMeta?.cookieStoreId ? { cookieStoreId: tabMeta.cookieStoreId } : {}) };
        break;
      }
      case 'page.snapshot': {
        tabLastActivity.set(params.tabId, Date.now());
        const [tabMeta, snap] = await Promise.all([
          browser.tabs.get(params.tabId).catch(() => null),
          browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Snapshot', params),
        ]);
        const enriched = { ...snap, ...(tabMeta?.cookieStoreId ? { cookieStoreId: tabMeta.cookieStoreId } : {}) };
        tabSnapshots.set(params.tabId, enriched);
        result = enriched;
        break;
      }
      case 'page.peekSnapshot': {
        // Strictly passive: never triggers AgentNative:Snapshot, never resets actor refs, never mutates activity!
        const cached = tabSnapshots.get(params.tabId);
        result = cached ?? {
          mode: 'act',
          tabId: params.tabId,
          cached: false,
          unavailable: true,
          nodes: [],
          text: '(No cached snapshot yet — run page.snapshot to capture live @eN refs)',
          savings: null,
        };
        break;
      }
      case 'page.diff': {
        tabLastActivity.set(params.tabId, Date.now());
        const prev = tabSnapshots.get(params.tabId) ?? null;
        const next = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Snapshot', params);
        tabSnapshots.set(params.tabId, next);
        result = { tabId: params.tabId, ...computeLiveDiff(prev, next) };
        break;
      }
      case 'page.rawHtml':
        tabLastActivity.set(params.tabId, Date.now());
        result = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:RawHtml', params);
        break;
      case 'page.screenshot': {
        tabLastActivity.set(params.tabId, Date.now());
        result = await captureBoundedTabScreenshot(params);
        break;
      }
      case 'page.act': {
        tabLastActivity.set(params.tabId, Date.now());
        const [tabMeta, actRes] = await Promise.all([
          browser.tabs.get(params.tabId).catch(() => null),
          browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Act', params),
        ]);
        if (actRes && actRes.ok === false) {
          const code = ACTION_ERROR_CODES[actRes.code] ?? -32603;
          return { jsonrpc: '2.0', id, error: { code, message: actRes.error ?? 'Action failed', data: { code: actRes.code } } };
        }
        result = { ...actRes, ...(tabMeta?.cookieStoreId ? { cookieStoreId: tabMeta.cookieStoreId } : {}) };
        break;
      }
      case 'page.upload': {
        tabLastActivity.set(params.tabId, Date.now());
        const [tabMeta, upRes] = await Promise.all([
          browser.tabs.get(params.tabId).catch(() => null),
          browser.agentNative.uploadFilesToTab(params.tabId, params.ref, params.files, {
            ...(params.expectedVersion !== undefined ? { expectedVersion: params.expectedVersion } : {}),
            ...(params.expectedOrigin ? { expectedOrigin: params.expectedOrigin } : {}),
            ...(params.expectedUrl ? { expectedUrl: params.expectedUrl } : {}),
          }),
        ]);
        if (upRes && upRes.ok === false) {
          const code = ACTION_ERROR_CODES[upRes.code] ?? -32603;
          return { jsonrpc: '2.0', id, error: { code, message: upRes.error ?? 'Upload failed', data: { code: upRes.code } } };
        }
        result = { ...upRes, ...(tabMeta?.cookieStoreId ? { cookieStoreId: tabMeta.cookieStoreId } : {}) };
        break;
      }
      case 'page.waitFor': {
        tabLastActivity.set(params.tabId, Date.now());
        const waitRes = await runWaitForAcrossNavigations(params.tabId, params);
        if (waitRes && waitRes.ok === false) {
          const code = ACTION_ERROR_CODES[waitRes.code] ?? -32013;
          return { jsonrpc: '2.0', id, error: { code, message: waitRes.error ?? 'Wait condition timed out', data: { code: waitRes.code, elapsedMs: waitRes.elapsedMs } } };
        }
        result = waitRes;
        break;
      }
      case 'containers.list':
        result = await browser.contextualIdentities.query({});
        break;
      case 'containers.create':
        result = await browser.contextualIdentities.create({
          name: params.name,
          color: params.color ?? 'blue',
          icon: params.icon ?? 'circle',
        });
        break;
      case 'containers.remove':
        result = await browser.contextualIdentities.remove(params.cookieStoreId);
        break;
      case 'cookies.list':
      case 'cookies.exportJar':
        result = await browser.cookies.getAll({
          ...(params.domain ? { domain: params.domain } : {}),
          ...(params.cookieStoreId ? { storeId: params.cookieStoreId } : {}),
        });
        break;
      case 'cookies.set': {
        // Explicit whitelist matching Firefox browser.cookies.set schema (uses normalized cookieStoreId)
        const details = {
          url: buildCookieUrl(params),
          name: String(params.name ?? ''),
          value: String(params.value ?? ''),
          ...(params.domain ? { domain: String(params.domain) } : {}),
          ...(params.path ? { path: String(params.path) } : {}),
          ...(params.secure !== undefined ? { secure: Boolean(params.secure) } : {}),
          ...(params.httpOnly !== undefined ? { httpOnly: Boolean(params.httpOnly) } : {}),
          storeId: String(params.cookieStoreId ?? 'firefox-default'),
        };
        result = await browser.cookies.set(details);
        break;
      }
      case 'cookies.importJar': {
        const rawList = Array.isArray(params.cookies) ? params.cookies : [];
        // Pre-validate EVERY cookie & confirm every destination store exists BEFORE mutating the first cookie!
        const knownStores = new Set(['firefox-default']);
        const stores = await browser.cookies.getAllCookieStores().catch(() => []);
        for (const s of stores) if (s?.id) knownStores.add(String(s.id));
        const identities = await browser.contextualIdentities.query({}).catch(() => []);
        for (const ci of identities) if (ci?.cookieStoreId) knownStores.add(String(ci.cookieStoreId));

        const prepared = rawList.map((c) => {
          const storeId = String(params.cookieStoreId ?? c.cookieStoreId ?? 'firefox-default');
          if (!knownStores.has(storeId)) {
            throw new Error(`Unknown cookie store: ${storeId}`);
          }
          return {
            url: buildCookieUrl(c),
            name: String(c.name ?? ''),
            value: String(c.value ?? ''),
            ...(c.domain ? { domain: String(c.domain) } : {}),
            path: String(c.path ?? '/'),
            secure: Boolean(c.secure ?? true),
            httpOnly: Boolean(c.httpOnly ?? false),
            storeId,
          };
        });
        const imported = [];
        for (const details of prepared) {
          const set = await browser.cookies.set(details);
          if (set) imported.push(set);
        }
        result = { importedCount: imported.length };
        break;
      }
      case 'cookies.remove': {
        result = await browser.cookies.remove({
          url: buildCookieUrl(params),
          name: String(params.name ?? ''),
          storeId: String(params.cookieStoreId ?? 'firefox-default'),
        });
        break;
      }
      case 'prefs.get':
        result = await browser.agentNative.getPref(params.name);
        break;
      case 'prefs.list': {
        const limit = clampInt(params.limit, 200, 1, 2000);
        const prefs = await browser.agentNative.listPrefs(params.prefix ?? '', limit);
        result = { count: prefs.length, prefs };
        break;
      }
      case 'prefs.set':
        result = await browser.agentNative.setPref(params.name, params.value);
        break;
      case 'prefs.snapshot': {
        const limit = clampInt(params.limit, 200, 1, 2000);
        const list = await browser.agentNative.listPrefs(params.prefix ?? '', limit);
        const snapshotId = `pref-snap-${nextPrefSnapId++}`;
        prefSnapshots.set(snapshotId, list);
        if (prefSnapshots.size > 20) {
          const oldest = prefSnapshots.keys().next().value;
          if (oldest) prefSnapshots.delete(oldest);
        }
        result = { snapshotId, count: list.length, prefs: list };
        break;
      }
      case 'prefs.restore': {
        const saved = prefSnapshots.get(params.snapshotId);
        if (!saved) throw new Error(`Unknown preference snapshot: ${params.snapshotId}`);
        let restoredCount = 0;
        const skippedLocked = [];
        for (const item of saved) {
          if (String(item.name).startsWith('extensions.agentNative.') || item.isLocked) {
            skippedLocked.push(item.name);
            continue;
          }
          try {
            if (item.hasUserValue && item.exists) {
              await browser.agentNative.setPref(item.name, item.value);
            } else {
              // Restore untouched default by clearing user branch instead of pinning a user override
              await browser.agentNative.setPref(item.name, null);
            }
            restoredCount++;
          } catch {
            skippedLocked.push(item.name);
          }
        }
        result = { restored: true, snapshotId: params.snapshotId, count: restoredCount, skippedLocked };
        break;
      }
      case 'addons.list':
        result = await browser.agentNative.listAddons();
        break;
      case 'addons.install':
        result = await browser.agentNative.installAddonFromPath(params.filePath, Boolean(params.temporary));
        break;
      case 'addons.setEnabled':
        result = await browser.agentNative.setAddonEnabled(params.addonId, Boolean(params.enabled));
        break;
      case 'addons.uninstall':
        result = await browser.agentNative.uninstallAddon(params.addonId);
        break;
      case 'har.configure':
        if (params.maxEntries !== undefined) harState.maxEntries = clampInt(params.maxEntries, harState.maxEntries, 1, 50_000);
        if (params.maxTotalBytes !== undefined) harState.maxTotalBytes = clampInt(params.maxTotalBytes, harState.maxTotalBytes, 4096, 128 * 1024 * 1024);
        if (params.maxBodyBytesPerEntry !== undefined) harState.maxBodyBytesPerEntry = clampInt(params.maxBodyBytesPerEntry, harState.maxBodyBytesPerEntry, 256, 2 * 1024 * 1024);
        if (params.captureBodies !== undefined) harState.captureBodies = Boolean(params.captureBodies);
        enforceHarCeilings();
        result = {
          currentEntries: harCount(),
          maxEntries: harState.maxEntries,
          currentBytes: harState.totalBytes,
          maxTotalBytes: harState.maxTotalBytes,
          maxBodyBytesPerEntry: harState.maxBodyBytesPerEntry,
          captureBodies: harState.captureBodies,
          utilizationPercent: Number(((harState.totalBytes / harState.maxTotalBytes) * 100).toFixed(2)),
        };
        break;
      case 'har.export': {
        const scrub = Boolean(params.scrubSecrets);
        const cursor = clampInt(params.cursor, 0, 0, 1_000_000);
        const maxBytes = clampInt(params.maxBytes, 800 * 1024, 4096, MAX_REPLY_BYTES);
        const allowedSet = Array.isArray(params.allowedContainerIds) ? new Set(params.allowedContainerIds) : null;
        const matched = [];
        for (let i = harState.head; i < harState.entries.length; i++) {
          const item = harState.entries[i];
          if (!item) continue;
          if (allowedSet && !allowedSet.has(item.cookieStoreId)) continue;
          if (params.tabId !== undefined && item.tabId !== params.tabId) continue;
          if (params.cookieStoreId !== undefined && item.cookieStoreId !== params.cookieStoreId) continue;
          matched.push(item);
        }
        const encoder = new TextEncoder();
        const utf8Len = (obj) => encoder.encode(JSON.stringify(obj)).length;
        const buildEnv = (entries, nextIdx, measuredBytes) => ({
          log: { version: '1.2', creator: { name: 'floorp-agent-native', version: '1.3.0' }, entries },
          pagination: {
            cursor,
            nextCursor: nextIdx < matched.length ? nextIdx : null,
            hasMore: nextIdx < matched.length,
            totalMatched: matched.length,
            pageBytes: measuredBytes,
            maxBytes,
          },
        });
        const fixedMarker = (entry) => ({
          startedDateTime: String(entry.startedDateTime ?? '').slice(0, 32),
          time: Number.isFinite(entry.time) ? entry.time : 0,
          _tabId: Number.isSafeInteger(entry._tabId) && entry._tabId >= 0 ? entry._tabId : null,
          _cookieStoreId: String(entry._cookieStoreId ?? 'firefox-default').slice(0, 64),
          _truncatedForTransport: true,
          _omittedForTransport: true,
          request: { method: String(entry.request?.method ?? 'GET').slice(0, 16), url: '[OMITTED_FOR_BUDGET]', httpVersion: 'HTTP/1.1', cookies: [], headers: [], queryString: [], headersSize: -1, bodySize: -1 },
          response: { status: Number.isFinite(entry.response?.status) ? entry.response.status : 0, statusText: '', httpVersion: 'HTTP/1.1', cookies: [], headers: [], content: { size: Number.isFinite(entry.response?.content?.size) ? entry.response.content.size : -1, mimeType: '', _truncatedForTransport: true, _omittedForTransport: true }, redirectURL: '', headersSize: -1, bodySize: -1 },
          cache: {},
          timings: { send: 0, wait: 0, receive: 0 },
        });

        // O(N) linear byte accounting: measure envelope overhead ONCE with worst-case widths
        const envelopeBaseBytes = utf8Len(buildEnv([], matched.length, maxBytes));
        const pageEntries = [];
        let runningBytes = envelopeBaseBytes;
        let idx = cursor;
        for (; idx < matched.length; idx++) {
          const item = matched[idx];
          let out = !scrub
            ? item.entry
            : {
                ...item.entry,
                request: { ...item.entry.request, cookies: [], headers: scrubHeaders(item.entry.request.headers) },
                response: { ...item.entry.response, cookies: [], headers: scrubHeaders(item.entry.response.headers) },
              };
          const sep = pageEntries.length > 0 ? 1 : 0;
          let entryBytes = utf8Len(out);
          if (pageEntries.length > 0 && runningBytes + sep + entryBytes > maxBytes) break;
          if (pageEntries.length === 0 && runningBytes + entryBytes > maxBytes) {
            const trimmed = {
              ...out,
              request: { ...out.request, url: String(out.request?.url ?? '').slice(0, 256) },
              response: {
                ...out.response,
                content: {
                  size: out.response?.content?.size ?? -1,
                  mimeType: String(out.response?.content?.mimeType ?? '').slice(0, 128),
                  _truncatedForTransport: true,
                },
              },
            };
            const trimBaseBytes = utf8Len(trimmed);
            const room = maxBytes - runningBytes - trimBaseBytes - 32;
            if (room > 64 && out.response?.content?.text) {
              trimmed.response.content.text = truncateUtf8Safe(out.response.content.text, room);
              if (runningBytes + utf8Len(trimmed) > maxBytes) {
                delete trimmed.response.content.text;
                trimmed.response.content._omittedForTransport = true;
              }
            } else {
              trimmed.response.content._omittedForTransport = true;
            }
            const finalTrimBytes = utf8Len(trimmed);
            if (runningBytes + finalTrimBytes <= maxBytes) {
              out = trimmed;
              entryBytes = finalTrimBytes;
            } else {
              out = fixedMarker(out);
              entryBytes = utf8Len(out);
              if (runningBytes + entryBytes > maxBytes) {
                throw new RangeError(`HAR maxBytes (${maxBytes}) is too small for minimal truncation envelope (${runningBytes + entryBytes} bytes)`);
              }
            }
          }
          pageEntries.push(out);
          runningBytes += sep + entryBytes;
        }
        result = buildEnv(pageEntries, idx, 0);
        for (let pass = 0; pass < 4; pass++) {
          const measured = utf8Len(result);
          if (result.pagination.pageBytes === measured) break;
          result.pagination.pageBytes = measured;
        }
        break;
      }
      case 'har.clear': {
        const allowedSet = Array.isArray(params.allowedContainerIds) ? new Set(params.allowedContainerIds) : null;
        if (params.tabId === undefined && params.cookieStoreId === undefined && !allowedSet) {
          harState.entries = [];
          harState.head = 0;
          harState.totalBytes = 0;
          result = { cleared: true };
        } else {
          const kept = [];
          let newBytes = 0;
          let removed = 0;
          for (let i = harState.head; i < harState.entries.length; i++) {
            const item = harState.entries[i];
            if (!item) continue;
            const inScope = !allowedSet || allowedSet.has(item.cookieStoreId);
            const matchesTab = params.tabId === undefined || item.tabId === params.tabId;
            const matchesStore = params.cookieStoreId === undefined || item.cookieStoreId === params.cookieStoreId;
            if (inScope && matchesTab && matchesStore) {
              removed++;
            } else {
              kept.push(item);
              newBytes += item.bytes;
            }
          }
          harState.entries = kept;
          harState.head = 0;
          harState.totalBytes = newBytes;
          result = { cleared: true, removed };
        }
        break;
      }
      case 'har.stats':
        result = {
          currentEntries: harCount(),
          maxEntries: harState.maxEntries,
          currentBytes: harState.totalBytes,
          maxTotalBytes: harState.maxTotalBytes,
          maxBodyBytesPerEntry: harState.maxBodyBytesPerEntry,
          captureBodies: harState.captureBodies,
          evictedTotal: harState.evicted,
          utilizationPercent: Number(((harState.totalBytes / harState.maxTotalBytes) * 100).toFixed(2)),
        };
        break;
      default:
        return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } };
    }
    return { jsonrpc: '2.0', id, result };
  } catch (err) {
    const code = err instanceof RangeError ? -32602 : -32603;
    return { jsonrpc: '2.0', id, error: { code, message: err?.message ?? String(err) } };
  }
}

function safePostReply(port, response) {
  if (port !== nativePort) return; // Never post a reply onto a replacement host connection!
  const encodedLen = new TextEncoder().encode(JSON.stringify(response)).length;
  const payload = encodedLen <= MAX_REPLY_BYTES
    ? response
    : {
        jsonrpc: '2.0',
        id: response.id ?? null,
        error: {
          code: -32040,
          message: `Serialized response (${encodedLen} bytes) exceeds Native Messaging safety budget (${MAX_REPLY_BYTES} bytes); paginate request.`,
        },
      };
  try {
    port.postMessage(payload);
  } catch (err) {
    console.error('[floorp-agent-native] postMessage failed:', err);
  }
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  const wait = reconnectDelayMs;
  reconnectDelayMs = Math.min(30_000, reconnectDelayMs * 2);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectNativeHost();
  }, wait);
}

function startInitialBlankTracker(maxWaitMs = 1500) {
  const completedBlankTabs = new Set();
  let targetTabId = null;
  let resolveWait = null;
  let timer = null;
  let disposed = false;

  const dispose = (outcome = { ready: false, status: 'cancelled' }) => {
    if (disposed) return;
    disposed = true;
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    if (browser.webNavigation?.onCompleted) {
      browser.webNavigation.onCompleted.removeListener(onBlankComplete);
    }
    browser.tabs.onRemoved.removeListener(onBlankRemoved);
    if (resolveWait) {
      const r = resolveWait;
      resolveWait = null;
      r(outcome);
    }
  };

  const onBlankComplete = (details) => {
    if (details.frameId !== 0 || details.url !== 'about:blank') return;
    completedBlankTabs.add(details.tabId);
    if (targetTabId !== null && details.tabId === targetTabId) {
      dispose({ ready: true, status: 'complete' });
    }
  };

  const onBlankRemoved = (tid) => {
    if (targetTabId !== null && tid === targetTabId) {
      dispose({ ready: false, status: 'closed' });
    }
  };

  if (browser.webNavigation?.onCompleted) {
    browser.webNavigation.onCompleted.addListener(onBlankComplete);
  }
  browser.tabs.onRemoved.addListener(onBlankRemoved);

  return {
    dispose: () => dispose({ ready: false, status: 'cancelled' }),
    waitForTab(tabId) {
      if (disposed) {
        return Promise.resolve({ ready: false, status: 'cancelled' });
      }
      if (!browser.webNavigation?.onCompleted) {
        dispose({ ready: false, status: 'unavailable' });
        return Promise.resolve({ ready: false, status: 'unavailable' });
      }
      if (completedBlankTabs.has(tabId)) {
        dispose({ ready: true, status: 'complete' });
        return Promise.resolve({ ready: true, status: 'complete' });
      }
      targetTabId = tabId;
      return new Promise((resolve) => {
        resolveWait = resolve;
        timer = setTimeout(() => dispose({ ready: false, status: 'timeout' }), maxWaitMs);
      });
    },
  };
}

function cancelActiveNavWaiter(tabId, reason = 'superseded') {
  const prior = activeNavWaiters.get(tabId);
  if (prior) {
    prior.cancel(reason);
  }
}

function createTabReadyWaiter(tabId, targetUrl, waitUntil = 'load', timeoutMs = 15_000) {
  // ALWAYS supersede any overlapping in-flight waiter on this tab — including commit & non-HTTP fast paths!
  cancelActiveNavWaiter(tabId, 'superseded');
  if (waitUntil === 'commit' || !/^https?:\/\//i.test(String(targetUrl ?? ''))) {
    return { promise: Promise.resolve({ loaded: true, status: 'commit' }), cancel() {} };
  }
  const requiredTerminal = waitUntil === 'domcontentloaded'
    ? browser.webNavigation?.onDOMContentLoaded
    : browser.webNavigation?.onCompleted;
  if (!browser.webNavigation?.onBeforeNavigate || !browser.webNavigation?.onCommitted || !requiredTerminal) {
    return {
      promise: Promise.resolve({ loaded: false, status: 'unavailable', error: 'Required webNavigation events are unavailable' }),
      cancel() {},
    };
  }
  const maxWait = clampInt(timeoutMs, 15_000, 100, 30_000);
  const seq = nextNavWaitSeq++;

  let settled = false;
  let cancelFn = () => {};

  const promise = new Promise((resolve) => {
    // Strict state machine (every HTTP load attaches BEFORE tabs.update initiates the load):
    //   'awaiting_start' -> 'started' (matching onBeforeNavigate) -> 'committed' (single accepted onCommitted) -> done
    let phase = 'awaiting_start';
    let trackedUrl = '';
    let acceptedDocumentId = null;
    let canonicalTarget = '';
    try { canonicalTarget = new URL(String(targetUrl)).href; } catch {}
    let timer = null;
    let abortTimer = null;

    const clearAbortTimer = () => {
      if (abortTimer !== null) {
        clearTimeout(abortTimer);
        abortTimer = null;
      }
    };

    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      clearAbortTimer();
      if (activeNavWaiters.get(tabId)?.seq === seq) {
        activeNavWaiters.delete(tabId);
      }
      browser.tabs.onRemoved.removeListener(onRemoved);
      browser.webNavigation.onBeforeNavigate.removeListener(onBeforeNav);
      browser.webNavigation.onCommitted.removeListener(onCommitted);
      if (browser.webNavigation.onDOMContentLoaded) {
        browser.webNavigation.onDOMContentLoaded.removeListener(onDcl);
      }
      if (browser.webNavigation.onCompleted) {
        browser.webNavigation.onCompleted.removeListener(onNavCompleted);
      }
      if (browser.webNavigation.onErrorOccurred) {
        browser.webNavigation.onErrorOccurred.removeListener(onNavErr);
      }
      resolve(outcome);
    };

    cancelFn = (reason = 'cancelled') => finish({ loaded: false, status: reason });
    activeNavWaiters.set(tabId, { seq, cancel: cancelFn });

    const matchesAcceptedDoc = (details) => {
      if (acceptedDocumentId && details.documentId && details.documentId !== acceptedDocumentId) {
        return false;
      }
      if (trackedUrl && details.url && details.url !== trackedUrl) {
        return false;
      }
      return true;
    };

    const onBeforeNav = (details) => {
      if (details.tabId !== tabId || details.frameId !== 0) return;
      // Once committed, ignore late/out-of-order onBeforeNavigate IPCs from the pre-swap Fission process;
      // any genuine replacement navigation (including to about:blank) will supersede cleanly in onCommitted!
      if (phase === 'committed') return;
      if (phase === 'awaiting_start') {
        if (!details.url || details.url === 'about:blank') return;
        let detailCanonical = details.url;
        try { detailCanonical = new URL(details.url).href; } catch {}
        if (!canonicalTarget || detailCanonical === canonicalTarget) {
          clearAbortTimer();
          phase = 'started';
          trackedUrl = details.url;
        }
        return;
      }
      // phase === 'started':
      // Treat an about:blank start (or any different top-level URL start) as a replacement navigation -> supersede!
      if (!details.url || details.url === 'about:blank') {
        finish({ loaded: false, status: 'superseded', url: details.url ?? '' });
        return;
      }
      let detailCanonical = details.url;
      try { detailCanonical = new URL(details.url).href; } catch {}
      if (!canonicalTarget || detailCanonical === canonicalTarget) {
        // Gecko Fission process-swap continuation after pre-commit NS_BINDING_ABORTED
        clearAbortTimer();
        trackedUrl = details.url;
        return;
      }
      finish({ loaded: false, status: 'superseded', url: details.url });
    };

    const onCommitted = (details) => {
      if (details.tabId !== tabId || details.frameId !== 0) return;
      // Ignore initial blank commits only while awaiting our target start
      if (phase === 'awaiting_start') return;
      // Check supersession BEFORE filtering about:blank so a replacement commit (including about:blank) supersedes cleanly!
      if (phase === 'committed') {
        finish({ loaded: false, status: 'superseded', url: details.url ?? '' });
        return;
      }
      // phase === 'started': an about:blank commit replaces our started HTTP navigation -> supersede!
      if (!details.url || details.url === 'about:blank') {
        finish({ loaded: false, status: 'superseded', url: details.url ?? '' });
        return;
      }
      clearAbortTimer();
      phase = 'committed';
      trackedUrl = details.url;
      acceptedDocumentId = details.documentId ?? null;
    };

    const onDcl = (details) => {
      if (details.tabId !== tabId || details.frameId !== 0) return;
      if (!details.url || details.url === 'about:blank') return;
      if (phase !== 'committed') return;
      if (!matchesAcceptedDoc(details)) return;
      if (waitUntil === 'domcontentloaded') {
        finish({ loaded: true, status: 'domcontentloaded', url: details.url });
      }
    };

    const onNavCompleted = (details) => {
      if (details.tabId !== tabId || details.frameId !== 0) return;
      if (!details.url || details.url === 'about:blank') return;
      if (phase !== 'committed') return;
      if (!matchesAcceptedDoc(details)) return;
      if (waitUntil === 'load') {
        finish({ loaded: true, status: 'complete', url: details.url });
      }
    };

    const onNavErr = (details) => {
      if (details.tabId !== tabId || details.frameId !== 0) return;
      if (!details.url || details.url === 'about:blank') return;
      // Ignore ALL prior-document errors (abort or non-abort) arriving BEFORE our requested navigation even started!
      if (phase === 'awaiting_start') return;
      const errStr = String(details.error ?? '');
      const isAbort = /2152398850|NS_BINDING_ABORTED|ABORT/i.test(errStr);
      // Once a document has committed with an acceptedDocumentId, a pre-commit Fission process-swap
      // NS_BINDING_ABORTED (which carries no documentId or a different pre-swap documentId) can arrive
      // out-of-order from the old content process and MUST NOT abort the committed document!
      if (phase === 'committed' && acceptedDocumentId && details.documentId !== acceptedDocumentId) {
        return;
      }
      // Ignore errors belonging to a different documentId or URL once we are tracking a specific navigation
      if (!matchesAcceptedDoc(details)) return;
      // Pre-commit NS_BINDING_ABORTED occurs transiently during Gecko Fission DocumentChannel process switches;
      // debounce briefly so a genuine process swap continues to onCommitted while a real abort still fails fast!
      if (isAbort && phase === 'started') {
        clearAbortTimer();
        abortTimer = setTimeout(() => {
          abortTimer = null;
          finish({ loaded: false, status: 'aborted', error: errStr });
        }, Math.min(1000, maxWait));
        return;
      }
      finish({ loaded: false, status: isAbort ? 'aborted' : 'error', error: errStr });
    };

    const onRemoved = (tid) => {
      if (tid === tabId) finish({ loaded: false, status: 'closed' });
    };

    browser.tabs.onRemoved.addListener(onRemoved);
    browser.webNavigation.onBeforeNavigate.addListener(onBeforeNav);
    browser.webNavigation.onCommitted.addListener(onCommitted);
    if (browser.webNavigation.onDOMContentLoaded) {
      browser.webNavigation.onDOMContentLoaded.addListener(onDcl);
    }
    if (browser.webNavigation.onCompleted) {
      browser.webNavigation.onCompleted.addListener(onNavCompleted);
    }
    if (browser.webNavigation.onErrorOccurred) {
      browser.webNavigation.onErrorOccurred.addListener(onNavErr);
    }

    timer = setTimeout(() => finish({ loaded: false, status: 'timeout' }), maxWait);
  });

  return { promise, cancel: cancelFn };
}

function isCrossDocWaitTransient(waitRes, err) {
  if (waitRes && waitRes.ok === false) {
    return waitRes.navigated === true
      || /Page navigated or destroyed while waiting/i.test(String(waitRes.error ?? ''));
  }
  if (err) {
    const msg = String(err?.message ?? err);
    if (/Unknown tabId/i.test(msg)) return false;
    return /destroyed before query|Actor .* destroyed|no active WindowGlobal|Message manager disconnected|WindowGlobal .* destroyed/i.test(msg);
  }
  return false;
}

function waitForCrossDocumentReady(tabId, prevUrl, maxWaitMs) {
  if (maxWaitMs <= 0) {
    return Promise.resolve({ ready: false, reason: 'timeout' });
  }
  return new Promise((resolve) => {
    let settled = false;
    let timer = null;
    let settleTimer = null;

    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (settleTimer !== null) {
        clearTimeout(settleTimer);
        settleTimer = null;
      }
      browser.tabs.onRemoved.removeListener(onRemoved);
      if (browser.tabs.onUpdated) {
        browser.tabs.onUpdated.removeListener(onTabUpdated);
      }
      if (browser.webNavigation?.onDOMContentLoaded) {
        browser.webNavigation.onDOMContentLoaded.removeListener(onDcl);
      }
      if (browser.webNavigation?.onCompleted) {
        browser.webNavigation.onCompleted.removeListener(onCompleted);
      }
      if (browser.webNavigation?.onErrorOccurred) {
        browser.webNavigation.onErrorOccurred.removeListener(onNavErr);
      }
      resolve(outcome);
    };

    const onRemoved = (tid) => {
      if (tid === tabId) finish({ ready: false, reason: 'closed' });
    };
    const onTabUpdated = (tid, changeInfo, tab) => {
      if (tid === tabId && changeInfo?.status === 'complete') {
        finish({ ready: true, reason: 'tab_complete', url: tab?.url ?? '' });
      }
    };
    const onDcl = (details) => {
      if (details.tabId === tabId && details.frameId === 0) {
        finish({ ready: true, reason: 'domcontentloaded', url: details.url ?? '' });
      }
    };
    const onCompleted = (details) => {
      if (details.tabId === tabId && details.frameId === 0) {
        finish({ ready: true, reason: 'complete', url: details.url ?? '' });
      }
    };
    const onNavErr = (details) => {
      if (details.tabId !== tabId || details.frameId !== 0) return;
      const errStr = String(details.error ?? '');
      if (/2152398850|NS_BINDING_ABORTED|ABORT/i.test(errStr)) return;
      finish({ ready: true, reason: 'nav_error', url: details.url ?? '' });
    };

    // Register listeners BEFORE querying tabs.get so zero fast transitions can race!
    browser.tabs.onRemoved.addListener(onRemoved);
    if (browser.tabs.onUpdated) {
      browser.tabs.onUpdated.addListener(onTabUpdated);
    }
    if (browser.webNavigation?.onDOMContentLoaded) {
      browser.webNavigation.onDOMContentLoaded.addListener(onDcl);
    }
    if (browser.webNavigation?.onCompleted) {
      browser.webNavigation.onCompleted.addListener(onCompleted);
    }
    if (browser.webNavigation?.onErrorOccurred) {
      browser.webNavigation.onErrorOccurred.addListener(onNavErr);
    }

    timer = setTimeout(() => finish({ ready: false, reason: 'timeout' }), maxWaitMs);

    browser.tabs.get(tabId)
      .then((tab) => {
        if (settled) return;
        if (!tab) {
          finish({ ready: false, reason: 'closed' });
          return;
        }
        if (tab.status !== 'loading') {
          if (prevUrl && tab.url && tab.url !== prevUrl) {
            finish({ ready: true, reason: 'already_navigated', url: tab.url });
            return;
          }
          settleTimer = setTimeout(() => finish({ ready: true, reason: 'settle', url: tab.url ?? '' }), Math.min(120, maxWaitMs));
        }
      })
      .catch(() => {
        finish({ ready: false, reason: 'closed' });
      });
  });
}

async function runWaitForAcrossNavigations(tabId, params) {
  const totalTimeoutMs = clampInt(params.timeoutMs, 5000, 50, 30_000);
  const startMs = Date.now();
  const deadline = startMs + totalTimeoutMs;
  const MAX_NAV_RETRIES = 12;

  for (let attempt = 0; attempt <= MAX_NAV_RETRIES; attempt++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      return {
        ok: false,
        code: 'WAIT_TIMEOUT',
        matched: false,
        elapsedMs: Date.now() - startMs,
        error: `Timed out after ${totalTimeoutMs}ms waiting for page condition`,
      };
    }

    const beforeTab = await browser.tabs.get(tabId).catch(() => null);
    if (!beforeTab) {
      return {
        ok: false,
        code: 'WAIT_TIMEOUT',
        matched: false,
        elapsedMs: Date.now() - startMs,
        error: `Tab ${tabId} was closed while waiting`,
      };
    }

    const attemptTimeoutMs = Math.max(50, Math.min(30_000, remainingMs));
    try {
      const waitRes = await browser.agentNative.queryTabActor(tabId, 'AgentNative:WaitFor', {
        ...params,
        timeoutMs: attemptTimeoutMs,
      });
      if (!waitRes || waitRes.ok !== false) {
        return { ...waitRes, elapsedMs: Date.now() - startMs };
      }
      if (!isCrossDocWaitTransient(waitRes, null) || attempt === MAX_NAV_RETRIES) {
        return { ...waitRes, elapsedMs: Date.now() - startMs };
      }
    } catch (err) {
      if (!isCrossDocWaitTransient(null, err) || attempt === MAX_NAV_RETRIES) {
        throw err;
      }
    }

    const waitBudget = deadline - Date.now();
    if (waitBudget <= 0) break;

    const navStep = await waitForCrossDocumentReady(tabId, beforeTab.url ?? '', waitBudget);
    if (navStep.reason === 'closed') {
      return {
        ok: false,
        code: 'WAIT_TIMEOUT',
        matched: false,
        elapsedMs: Date.now() - startMs,
        error: `Tab ${tabId} was closed while waiting`,
      };
    }
    if (navStep.reason === 'timeout') break;
  }

  return {
    ok: false,
    code: 'WAIT_TIMEOUT',
    matched: false,
    elapsedMs: Date.now() - startMs,
    error: `Timed out after ${totalTimeoutMs}ms waiting for page condition`,
  };
}

async function connectNativeHost() {
  try {
    const useDirect = typeof browser.agentNative?.hasDirectHostConfig === 'function'
      && await browser.agentNative.hasDirectHostConfig().catch(() => false);

    if (useDirect) {
      const port = {
        isDirect: true,
        postMessage(payload) {
          browser.agentNative.postDirectHostMessage(payload).catch((err) => {
            console.error('[floorp-agent-native] direct postMessage failed:', err);
          });
        },
      };
      nativePort = port;
      const onDirectMsg = async (msg) => {
        if (nativePort !== port) return;
        reconnectDelayMs = 1000;
        if (msg && typeof msg.method === 'string') {
          const response = await handleRpc(msg);
          safePostReply(port, response);
          return;
        }
        if (msg && msg.id !== undefined && pendingSidebarCalls.has(msg.id)) {
          const pending = pendingSidebarCalls.get(msg.id);
          pendingSidebarCalls.delete(msg.id);
          clearTimeout(pending.timer);
          pending.resolve(msg);
        }
      };
      const onDirectDisc = () => {
        browser.agentNative.onDirectHostMessage.removeListener(onDirectMsg);
        browser.agentNative.onDirectHostDisconnect.removeListener(onDirectDisc);
        if (nativePort === port) nativePort = null;
        for (const [id, pending] of pendingSidebarCalls.entries()) {
          clearTimeout(pending.timer);
          pending.resolve({ jsonrpc: '2.0', id, error: { code: -32050, message: 'Direct native host disconnected' } });
        }
        pendingSidebarCalls.clear();
        scheduleReconnect();
      };
      // Register listeners BEFORE spawning direct host so zero early frames or disconnects can race!
      browser.agentNative.onDirectHostMessage.addListener(onDirectMsg);
      browser.agentNative.onDirectHostDisconnect.addListener(onDirectDisc);
      try {
        await browser.agentNative.connectDirectHost();
      } catch (directErr) {
        browser.agentNative.onDirectHostMessage.removeListener(onDirectMsg);
        browser.agentNative.onDirectHostDisconnect.removeListener(onDirectDisc);
        throw directErr;
      }
      return;
    }

    const port = browser.runtime.connectNative(NATIVE_HOST_NAME);
    nativePort = port;
    port.onMessage.addListener(async (msg) => {
      reconnectDelayMs = 1000; // Healthy traffic resets reconnect backoff
      if (msg && typeof msg.method === 'string') {
        const response = await handleRpc(msg);
        safePostReply(port, response);
        return;
      }
      if (msg && msg.id !== undefined && pendingSidebarCalls.has(msg.id)) {
        const pending = pendingSidebarCalls.get(msg.id);
        pendingSidebarCalls.delete(msg.id);
        clearTimeout(pending.timer);
        pending.resolve(msg);
      }
    });
    port.onDisconnect.addListener(() => {
      if (nativePort === port) {
        nativePort = null;
      }
      for (const [id, pending] of pendingSidebarCalls.entries()) {
        clearTimeout(pending.timer);
        pending.resolve({ jsonrpc: '2.0', id, error: { code: -32050, message: 'Native host disconnected' } });
      }
      pendingSidebarCalls.clear();
      scheduleReconnect();
    });
  } catch (err) {
    console.error('[floorp-agent-native] connectNative failed:', err);
    nativePort = null;
    scheduleReconnect();
  }
}

browser.runtime.onMessage.addListener((msg) => {
  if (msg?.type === 'sidebar.status') {
    return handleRpc({ id: 'sidebar', method: 'system.memoryStats', params: {} }).then(async (memRes) => {
      const healthRes = await handleRpc({ id: 'sidebar-health', method: 'system.health', params: {} });
      return { ...memRes, health: healthRes.result };
    });
  }
  if (msg?.type === 'sidebar.runAgent') {
    const port = nativePort;
    if (!port) return Promise.resolve({ queued: false, error: 'Native host not connected' });
    const reqId = `sidebar-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        pendingSidebarCalls.delete(reqId);
        resolve({ queued: true, error: 'Timed out waiting for host agent response' });
      }, 30_000);
      pendingSidebarCalls.set(reqId, { resolve, timer });
      try {
        port.postMessage({ jsonrpc: '2.0', id: reqId, method: 'agent.run', params: msg.params ?? {} });
      } catch (err) {
        clearTimeout(timer);
        pendingSidebarCalls.delete(reqId);
        resolve({ queued: false, error: err?.message ?? String(err) });
      }
    });
  }
  return undefined;
});

browser.agentNative.registerActors()
  .then(() => connectNativeHost())
  .catch((err) => console.error('[floorp-agent-native] Failed to register Gecko actors:', err));
