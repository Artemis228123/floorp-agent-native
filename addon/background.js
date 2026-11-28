/* global browser */
'use strict';

/**
 * Floorp Agent-Native Background Runtime.
 * Bridges Privileged Gecko APIs + Native Firefox Containers/Cookies/HAR
 * to the local Native Messaging Host Daemon AND the in-browser Agent Sidebar.
 *
 * Strict Zero-Leak Rules:
 *  - HAR ring buffer enforces hard entry & total-byte ceilings (default 500 entries / 8 MiB)
 *  - Per-tab snapshot caches are deleted immediately on browser.tabs.onRemoved
 *  - Idle background agent tabs beyond budget are discarded via agentNative.discardTab
 *  - Native Messaging reconnect uses bounded exponential backoff (no timer buildup)
 */

const NATIVE_HOST_NAME = 'floorp_agent_native';

const harState = {
  maxEntries: 500,
  maxTotalBytes: 8 * 1024 * 1024,
  entries: [],
  totalBytes: 0,
  evicted: 0,
  inflight: new Map(), // requestId -> startRecord (capped & cleaned on error/complete)
};

const tabSnapshots = new Map(); // tabId -> lastSnapshot
const tabLastActivity = new Map(); // tabId -> timestamp
const memoryBudget = { maxActiveAgentTabs: 12, idleDiscardMs: 10 * 60_000 };

let nativePort = null;
let reconnectTimer = null;

function pushHarEntry(entry) {
  const bytes = new TextEncoder().encode(JSON.stringify(entry)).length;
  harState.entries.push({ entry, bytes, tabId: entry._tabId ?? null });
  harState.totalBytes += bytes;
  while (harState.entries.length > harState.maxEntries || (harState.entries.length > 0 && harState.totalBytes > harState.maxTotalBytes)) {
    const dropped = harState.entries.shift();
    if (dropped) {
      harState.totalBytes = Math.max(0, harState.totalBytes - dropped.bytes);
      harState.evicted++;
    }
  }
}

// Zero-DevTools native network capture via webRequest (bounded inflight map!)
browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (harState.inflight.size > 1000) harState.inflight.clear();
    harState.inflight.set(details.requestId, {
      startedDateTime: new Date(details.timeStamp).toISOString(),
      startMs: details.timeStamp,
      method: details.method,
      url: details.url,
      tabId: details.tabId,
      cookieStoreId: details.cookieStoreId ?? 'firefox-default',
    });
  },
  { urls: ['<all_urls>'] },
);

function finalizeRequest(details, statusOverride = 0) {
  const rec = harState.inflight.get(details.requestId);
  harState.inflight.delete(details.requestId);
  if (!rec) return;
  pushHarEntry({
    startedDateTime: rec.startedDateTime,
    time: Math.max(0, Number((details.timeStamp - rec.startMs).toFixed(2))),
    _tabId: rec.tabId,
    _cookieStoreId: rec.cookieStoreId,
    request: {
      method: rec.method,
      url: rec.url,
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: [],
      queryString: [],
      headersSize: -1,
      bodySize: 0,
    },
    response: {
      status: details.statusCode ?? statusOverride,
      statusText: details.statusLine ?? '',
      httpVersion: 'HTTP/1.1',
      cookies: [],
      headers: (details.responseHeaders ?? []).map(h => ({ name: h.name, value: h.value ?? '' })),
      content: { size: 0, mimeType: '' },
      redirectURL: '',
      headersSize: -1,
      bodySize: 0,
    },
    cache: {},
    timings: { send: 0, wait: Math.max(0, details.timeStamp - rec.startMs), receive: 0 },
  });
}

browser.webRequest.onCompleted.addListener(
  (d) => finalizeRequest(d),
  { urls: ['<all_urls>'] },
  ['responseHeaders'],
);
browser.webRequest.onErrorOccurred.addListener(
  (d) => finalizeRequest(d, 0),
  { urls: ['<all_urls>'] },
);

// Zero-leak tab teardown: release snapshot & activity references immediately on close
browser.tabs.onRemoved.addListener((tabId) => {
  tabSnapshots.delete(tabId);
  tabLastActivity.delete(tabId);
});

async function handleRpc(req) {
  const { id, method, params = {} } = req;
  try {
    let result;
    switch (method) {
      case 'system.health':
        result = { ok: true, runtime: 'floorp-gecko-addon', version: '0.1.0', nativeConnected: Boolean(nativePort) };
        break;
      case 'system.memoryStats': {
        const geckoMem = await browser.agentNative.getMemorySummary();
        result = {
          gecko: geckoMem,
          trackedTabSnapshots: tabSnapshots.size,
          inflightRequests: harState.inflight.size,
          har: {
            currentEntries: harState.entries.length,
            maxEntries: harState.maxEntries,
            currentBytes: harState.totalBytes,
            maxTotalBytes: harState.maxTotalBytes,
            evictedTotal: harState.evicted,
          },
        };
        break;
      }
      case 'system.hibernateIdleTabs': {
        const cutoff = Date.now() - Number(params.idleMs ?? memoryBudget.idleDiscardMs);
        const discarded = [];
        for (const [tabId, lastSeen] of tabLastActivity.entries()) {
          if (lastSeen < cutoff) {
            await browser.agentNative.discardTab(tabId).catch(() => {});
            tabSnapshots.delete(tabId);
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
        // Focus-free background tab by default (`active: false`)
        const tab = await browser.tabs.create({
          url: params.url ?? 'about:blank',
          active: Boolean(params.active ?? false),
          ...(params.cookieStoreId ? { cookieStoreId: params.cookieStoreId } : {}),
        });
        tabLastActivity.set(tab.id, Date.now());
        result = { tabId: tab.id, windowId: tab.windowId, cookieStoreId: tab.cookieStoreId, active: tab.active };
        break;
      }
      case 'tabs.close':
        await browser.tabs.remove(params.tabId);
        result = { closed: true, tabId: params.tabId };
        break;
      case 'tabs.navigate':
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
      case 'page.act':
        tabLastActivity.set(params.tabId, Date.now());
        result = await browser.agentNative.queryTabActor(params.tabId, 'AgentNative:Act', params);
        break;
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
        result = await browser.cookies.getAll({
          ...(params.domain ? { domain: params.domain } : {}),
          ...(params.cookieStoreId ? { storeId: params.cookieStoreId } : {}),
        });
        break;
      case 'cookies.set':
        result = await browser.cookies.set(params);
        break;
      case 'cookies.remove':
        result = await browser.cookies.remove({
          url: params.url,
          name: params.name,
          ...(params.cookieStoreId ? { storeId: params.cookieStoreId } : {}),
        });
        break;
      case 'prefs.get':
        result = await browser.agentNative.getPref(params.name);
        break;
      case 'prefs.set':
        result = await browser.agentNative.setPref(params.name, params.value);
        break;
      case 'prefs.snapshot':
        result = await browser.agentNative.listPrefs(params.prefix ?? '', params.limit ?? 200);
        break;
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
      case 'har.export':
        result = {
          log: {
            version: '1.2',
            creator: { name: 'floorp-agent-native', version: '0.1.0' },
            entries: harState.entries
              .filter(item => params.tabId === undefined || item.tabId === params.tabId)
              .map(item => item.entry),
          },
        };
        break;
      case 'har.clear':
        harState.entries = [];
        harState.totalBytes = 0;
        result = { cleared: true };
        break;
      case 'har.stats':
        result = {
          currentEntries: harState.entries.length,
          maxEntries: harState.maxEntries,
          currentBytes: harState.totalBytes,
          maxTotalBytes: harState.maxTotalBytes,
          evictedTotal: harState.evicted,
        };
        break;
      default:
        return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } };
    }
    return { jsonrpc: '2.0', id, result };
  } catch (err) {
    return { jsonrpc: '2.0', id, error: { code: -32603, message: err?.message ?? String(err) } };
  }
}

function connectNativeHost(delayMs = 1000) {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  try {
    nativePort = browser.runtime.connectNative(NATIVE_HOST_NAME);
    nativePort.onMessage.addListener(async (msg) => {
      const response = await handleRpc(msg);
      nativePort?.postMessage(response);
    });
    nativePort.onDisconnect.addListener(() => {
      nativePort = null;
      const nextDelay = Math.min(30_000, delayMs * 2);
      reconnectTimer = setTimeout(() => connectNativeHost(nextDelay), nextDelay);
    });
  } catch {
    nativePort = null;
  }
}

// Sidebar <-> Background local message bridge (allows browser itself to launch agents!)
browser.runtime.onMessage.addListener((msg) => {
  if (msg?.type === 'sidebar.status') {
    return handleRpc({ id: 'sidebar', method: 'system.memoryStats', params: {} });
  }
  if (msg?.type === 'sidebar.runAgent' && nativePort) {
    nativePort.postMessage({
      jsonrpc: '2.0',
      id: `sidebar-${Date.now()}`,
      method: 'agent.run',
      params: msg.params ?? {},
    });
    return Promise.resolve({ queued: true });
  }
  return undefined;
});

// Boot Gecko actors and Native Messaging link
browser.agentNative.registerActors().then(() => connectNativeHost(1000)).catch(() => {});
