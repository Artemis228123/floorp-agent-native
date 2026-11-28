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
  INVALID_ACTION: -32602,
};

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
  const bytes = new TextEncoder().encode(JSON.stringify(entry)).length;
  harState.entries.push({ entry, bytes, tabId: entry._tabId ?? null, cookieStoreId: entry._cookieStoreId ?? 'firefox-default' });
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

function computeLiveDiff(prev, next) {
  const urlChanged = Boolean(prev?.url && next?.url && prev.url.split('#')[0] !== next.url.split('#')[0]);
  if (!prev || urlChanged) {
    return {
      mode: 'diff',
      fullReset: true,
      resetReason: urlChanged ? 'url_changed' : 'initial_snapshot',
      fromVersion: prev?.snapshotVersion ?? null,
      toVersion: next.snapshotVersion,
      humanGateChanged: Boolean(next.humanGate?.detected),
      humanGate: next.humanGate ?? { detected: false, reason: null },
      added: next.nodes,
      changed: [],
      removed: [],
      text: next.text,
    };
  }
  const fp = (n) => JSON.stringify([n.role, n.label, n.redacted ? '[redacted]' : (n.value ?? ''), n.href ?? '', n.disabled, n.hidden, n.checked, n.obscuredBy ?? '']);
  const prevMap = new Map(prev.nodes.map(n => [n.ref, n]));
  const nextMap = new Map(next.nodes.map(n => [n.ref, n]));
  const added = [];
  const changed = [];
  const removed = [];
  for (const [ref, n] of nextMap) {
    const old = prevMap.get(ref);
    if (!old) added.push(n);
    else if (fp(old) !== fp(n)) changed.push({ before: old, after: n });
  }
  for (const [ref, old] of prevMap) {
    if (!nextMap.has(ref)) removed.push(old);
  }
  const prevGate = Boolean(prev.humanGate?.detected);
  const nextGate = Boolean(next.humanGate?.detected);
  const humanGateChanged = prevGate !== nextGate;

  const lines = [`diff v${prev.snapshotVersion} -> v${next.snapshotVersion} (${next.url || 'local'})`];
  if (humanGateChanged) lines.push(nextGate ? '+ ! human_gate_detected: handoff required' : '- ! human_gate_cleared');
  for (const n of added) lines.push(`+ ${n.ref} ${n.role} "${n.label}"`);
  for (const c of changed) lines.push(`~ ${c.after.ref} ${c.after.role} "${c.after.label}"`);
  for (const n of removed) lines.push(`- ${n.ref} ${n.role} "${n.label}"`);
  if (lines.length === 1) lines.push('= no interactive changes');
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
    text: lines.join('\n'),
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

  let bodyText = '';
  if (rec.bodyChunks.length > 0) {
    const merged = new Uint8Array(rec.bodyBytes);
    let offset = 0;
    for (const part of rec.bodyChunks) {
      merged.set(part, offset);
      offset += part.byteLength;
    }
    bodyText = new TextDecoder('utf-8', { fatal: false }).decode(merged);
  }
  releaseInflightCapture(rec);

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
      bodySize: 0,
    },
    response: {
      status: rec.statusCode ?? 0,
      statusText: rec.statusLine ?? '',
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: rec.responseHeaders ?? [],
      content: {
        size: rec.bodyOriginalBytes,
        mimeType: rec.mimeType ?? '',
        ...(bodyText ? { text: bodyText } : {}),
        ...(rec.bodyTruncated ? { _truncated: true } : {}),
      },
      redirectURL: rec.redirectURL,
      headersSize: -1,
      bodySize: rec.bodyOriginalBytes,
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
      tabId: details.tabId,
      cookieStoreId: details.cookieStoreId ?? 'firefox-default',
      requestHeaders: [],
      responseHeaders: [],
      redirectURL: '',
      statusCode: 0,
      statusLine: '',
      mimeType: '',
      bodyChunks: [],
      bodyBytes: 0,
      bodyOriginalBytes: 0,
      bodyTruncated: false,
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
    rec.mimeType = ct;
    if (!harState.captureBodies || !TEXTUAL_MIME_RE.test(ct)) return;
    if (harState.inflightCaptureBytes >= GLOBAL_INFLIGHT_CAPTURE_CAP) return;
    if (typeof browser.webRequest.filterResponseData !== 'function' || !/^https?:/i.test(details.url)) return;

    try {
      const filter = browser.webRequest.filterResponseData(details.requestId);
      rec.filter = filter;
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
        rec.filterDone = true;
        try { filter.close(); } catch {}
        tryFinalizeRequest(rec);
      };
      filter.onerror = () => {
        releaseInflightCapture(rec);
        rec.filterDone = true;
        tryFinalizeRequest(rec);
      };
    } catch {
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
      case 'system.health':
        result = { ok: true, protocolVersion: '1.2.0', engine: 'gecko-native-addon', devToolsAttached: false, cdpAttached: false, nativeConnected: Boolean(nativePort) };
        break;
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
        const tab = await browser.tabs.create({
          url: params.url ?? 'about:blank',
          active: Boolean(params.active ?? false),
          ...(params.cookieStoreId ? { cookieStoreId: params.cookieStoreId } : {}),
        });
        tabLastActivity.set(tab.id, Date.now());
        await enforceMaxActiveTabs(tab.id);
        result = { tabId: tab.id, windowId: tab.windowId, cookieStoreId: tab.cookieStoreId, active: tab.active, backgroundMode: !tab.active };
        break;
      }
      case 'tabs.openBackgroundWindow': {
        const prevWin = await browser.windows.getLastFocused().catch(() => null);
        const win = await browser.windows.create({
          url: params.url ?? 'about:blank',
          ...(params.cookieStoreId ? { cookieStoreId: params.cookieStoreId } : {}),
        });
        const updated = await browser.windows.update(win.id, { state: 'minimized' }).catch(() => win);
        if (prevWin?.id && prevWin.id !== win.id) {
          await browser.windows.update(prevWin.id, { focused: true }).catch(() => {});
        }
        const firstTab = win.tabs?.[0];
        if (firstTab?.id !== undefined) tabLastActivity.set(firstTab.id, Date.now());
        result = {
          windowId: win.id,
          tabId: firstTab?.id ?? null,
          minimized: updated.state === 'minimized',
          focused: Boolean(updated.focused),
        };
        break;
      }
      case 'tabs.close':
        await browser.tabs.remove(params.tabId);
        result = { closed: true, tabId: params.tabId };
        break;
      case 'tabs.navigate':
        tabSnapshots.delete(params.tabId);
        await browser.tabs.update(params.tabId, { url: params.url });
        tabLastActivity.set(params.tabId, Date.now());
        result = { tabId: params.tabId, url: params.url };
        break;
      case 'tabs.handoffHuman':
        result = await browser.agentNative.surfaceTabForHuman(params.tabId, params.reason);
        break;
      case 'page.read':
        tabLastActivity.set(params.tabId, Date.now());
        result = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Read', params);
        break;
      case 'page.snapshot': {
        tabLastActivity.set(params.tabId, Date.now());
        const snap = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Snapshot', params);
        tabSnapshots.set(params.tabId, snap);
        result = snap;
        break;
      }
      case 'page.peekSnapshot': {
        const cached = tabSnapshots.get(params.tabId);
        if (cached) {
          result = cached;
        } else {
          const snap = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Snapshot', params);
          tabSnapshots.set(params.tabId, snap);
          result = snap;
        }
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
      case 'page.act': {
        tabLastActivity.set(params.tabId, Date.now());
        const actRes = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Act', params);
        if (actRes && actRes.ok === false) {
          const code = ACTION_ERROR_CODES[actRes.code] ?? -32603;
          return { jsonrpc: '2.0', id, error: { code, message: actRes.error ?? 'Action failed', data: { code: actRes.code } } };
        }
        result = actRes;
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
        // Explicit whitelist matching Firefox browser.cookies.set schema (storeId, required url)
        const details = {
          url: buildCookieUrl(params),
          name: String(params.name ?? ''),
          value: String(params.value ?? ''),
          ...(params.domain ? { domain: String(params.domain) } : {}),
          ...(params.path ? { path: String(params.path) } : {}),
          ...(params.secure !== undefined ? { secure: Boolean(params.secure) } : {}),
          ...(params.httpOnly !== undefined ? { httpOnly: Boolean(params.httpOnly) } : {}),
          ...(params.cookieStoreId || params.storeId ? { storeId: String(params.cookieStoreId ?? params.storeId) } : {}),
        };
        result = await browser.cookies.set(details);
        break;
      }
      case 'cookies.importJar': {
        const imported = [];
        for (const c of params.cookies ?? []) {
          const details = {
            url: buildCookieUrl(c),
            name: String(c.name ?? ''),
            value: String(c.value ?? ''),
            ...(c.domain ? { domain: String(c.domain) } : {}),
            path: String(c.path ?? '/'),
            secure: Boolean(c.secure ?? true),
            httpOnly: Boolean(c.httpOnly ?? false),
            storeId: String(params.cookieStoreId ?? c.cookieStoreId ?? c.storeId ?? 'firefox-default'),
          };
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
          ...(params.cookieStoreId || params.storeId ? { storeId: String(params.cookieStoreId ?? params.storeId) } : {}),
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
          if (item.isLocked) {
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
        const pageEntries = [];
        let pageBytes = 256;
        let idx = cursor;
        for (; idx < matched.length; idx++) {
          const item = matched[idx];
          const out = !scrub
            ? item.entry
            : {
                ...item.entry,
                request: { ...item.entry.request, cookies: [], headers: scrubHeaders(item.entry.request.headers) },
                response: { ...item.entry.response, cookies: [], headers: scrubHeaders(item.entry.response.headers) },
              };
          const bytes = new TextEncoder().encode(JSON.stringify(out)).length + 2;
          if (pageEntries.length > 0 && pageBytes + bytes > maxBytes) break;
          pageEntries.push(out);
          pageBytes += bytes;
        }
        const hasMore = idx < matched.length;
        result = {
          log: { version: '1.2', creator: { name: 'floorp-agent-native', version: '1.2.0' }, entries: pageEntries },
          pagination: { cursor, nextCursor: hasMore ? idx : null, hasMore, totalMatched: matched.length, pageBytes, maxBytes },
        };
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
              newBytes += item.byteSize;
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

function connectNativeHost() {
  try {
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
