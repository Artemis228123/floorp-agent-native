/**
 * High-fidelity in-process Floorp / Gecko Native Control Runtime.
 * Implements the exact same 28-method JSON-RPC contract as addon/background.js
 * + addon/experiment/api.js + addon/actors/AgentNativeChild.sys.mjs so that:
 *  - Every CLI command, MCP tool, IPC daemon call, and interactive workbench demo
 *    works deterministically offline with zero external dependencies.
 *  - Multi-thousand-cycle memory leak soak benchmarks can stress-test the exact
 *    WeakMap ref-registry, HAR ring buffer, snapshot cache eviction, and tab hibernation logic.
 */

import { BoundedHarRingBuffer } from '../har-buffer/ring-buffer.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy } from '../protocol/capabilities.mjs';
import {
  createErrorResponse,
  createResponse,
  ERROR_CODES,
  METHODS,
  PROTOCOL_VERSION,
  validateIncomingRequest,
} from '../protocol/schema.mjs';
import { buildAriaSnapshot, EphemeralRefRegistry } from '../snapshot-engine/aria-tree.mjs';
import { diffAriaSnapshots } from '../snapshot-engine/diff-engine.mjs';
import { extractReadableMarkdown } from '../snapshot-engine/readability.mjs';
import { EmbeddedAgentRunner } from './agent-runner.mjs';

const DEFAULT_DEMO_HTML = `<!doctype html>
<html lang="en">
<head>
  <title>Checkout Orders — Ops Portal</title>
  <style>body{font-family:sans-serif;background:#111;color:#eee}.grid{display:grid;gap:16px}.btn{padding:8px}</style>
  <script>window.__BOOT__ = { analytics: "noisy-payload-".repeat(40) };</script>
</head>
<body>
  <nav><a href="/home">Home</a><a href="/billing">Billing</a><a href="/settings">Settings</a></nav>
  <main>
    <h1>Pending Orders</h1>
    <p>Inspect failed checkout webhooks and replay idempotent captures safely without leaking customer session cookies.</p>
    <div class="toolbar">
      <input type="search" name="q" aria-label="Filter orders" placeholder="Search order ID..." value="">
      <select name="status" aria-label="Status filter"><option value="all">All</option><option value="failed">Failed</option></select>
      <button type="button" aria-label="Replay selected">Replay selected</button>
      <button type="button" disabled aria-label="Delete archive">Delete archive</button>
    </div>
    <table>
      <tr><th>Order</th><th>Region</th><th>Status</th></tr>
      <tr><td>ORD-9041</td><td>us-east</td><td>503 Retryable</td></tr>
      <tr><td>ORD-9042</td><td>eu-west</td><td>200 Captured</td></tr>
    </table>
    <a href="https://docs.example.test/webhooks/replay">Webhook replay guide</a>
    <a href="https://status.example.test/incidents/412">Incident 412</a>
  </main>
  <footer>Copyright Example Corp — legal privacy terms telemetry cookies</footer>
</body>
</html>`;

export class FloorpNativeRuntime {
  #policy;
  #har;
  #agentRunner;
  #nextTabId = 1;
  #nextContainerIdx = 1;
  #tabs = new Map(); // tabId -> { tabId, url, html, cookieStoreId, active, discarded, lastActivityMs, refs, lastSnapshot }
  #containers = new Map(); // cookieStoreId -> { cookieStoreId, name, color, icon }
  #cookies = new Map(); // `${storeId}|${domain}|${path}|${name}` -> cookie
  #prefs = new Map(); // name -> { type, value }
  #prefSnapshots = new Map(); // snapshotId -> Map copy
  #addons = new Map(); // addonId -> { id, name, version, enabled, temporary, sourcePath }
  #humanHandoffLog = [];
  #maxActiveTabs;

  constructor(options = {}) {
    this.#policy = options.policy ?? createCapabilityPolicy(ALL_CAPABILITIES);
    this.#har = new BoundedHarRingBuffer(options.harOptions);
    this.#maxActiveTabs = Math.max(2, Number(options.maxActiveTabs ?? 16));
    this.#agentRunner = new EmbeddedAgentRunner(
      (method, params) => this.invoke(method, params),
      { maxHistory: options.maxAgentHistory ?? 100 },
    );

    // Seed native Firefox default containers, prefs, built-in system add-on, and 1 sample tab
    this.#containers.set('firefox-default', { cookieStoreId: 'firefox-default', name: 'Default', color: 'toolbar', icon: 'circle' });
    this.#containers.set('firefox-container-1', { cookieStoreId: 'firefox-container-1', name: 'Agent Sandbox', color: 'blue', icon: 'briefcase' });
    this.#containers.set('firefox-container-2', { cookieStoreId: 'firefox-container-2', name: 'Work Ops', color: 'green', icon: 'fingerprint' });

    this.#prefs.set('extensions.experiments.enabled', { type: 'bool', value: true });
    this.#prefs.set('privacy.userContext.enabled', { type: 'bool', value: true });
    this.#prefs.set('browser.tabs.unloadOnLowMemory', { type: 'bool', value: true });
    this.#prefs.set('network.http.max-persistent-connections-per-server', { type: 'int', value: 6 });
    this.#prefs.set('floorp.agent.tokenMode', { type: 'string', value: 'read' });

    this.#addons.set('agent-native@floorp.local', {
      id: 'agent-native@floorp.local',
      name: 'Floorp Agent-Native Control Layer',
      version: '0.1.0',
      enabled: true,
      temporary: false,
      sourcePath: 'addon/',
    });

    if (options.seedDemo !== false) {
      const tab = this.#createTabInternal({
        url: 'https://ops.example.test/orders',
        html: DEFAULT_DEMO_HTML,
        cookieStoreId: 'firefox-container-1',
        active: false,
      });
      this.#cookies.set('firefox-container-1|ops.example.test|/|session_scope', {
        name: 'session_scope',
        value: 'container-isolated-001',
        domain: 'ops.example.test',
        path: '/',
        httpOnly: true,
        secure: true,
        cookieStoreId: 'firefox-container-1',
      });
      this.#har.record({
        tabId: tab.tabId,
        cookieStoreId: tab.cookieStoreId,
        method: 'GET',
        url: 'https://ops.example.test/orders',
        status: 200,
        statusText: 'OK',
        time: 42.3,
        requestHeaders: [{ name: 'Accept', value: 'text/html' }],
        responseHeaders: [{ name: 'Content-Type', value: 'text/html; charset=utf-8' }],
        responseMimeType: 'text/html',
        responseBody: '<html>...</html>',
      });
      this.#har.record({
        tabId: tab.tabId,
        cookieStoreId: tab.cookieStoreId,
        method: 'POST',
        url: 'https://ops.example.test/api/webhooks/replay',
        status: 503,
        statusText: 'Service Unavailable',
        time: 184.7,
        requestHeaders: [{ name: 'Authorization', value: 'example-placeholder-token' }],
        responseHeaders: [{ name: 'Retry-After', value: '5' }],
        responseMimeType: 'application/json',
        responseBody: '{"error":"upstream timeout","orderId":"ORD-9041"}',
      });
    }
  }

  #createTabInternal({ url = 'about:blank', html = '', cookieStoreId = 'firefox-default', active = false }) {
    if (!this.#containers.has(cookieStoreId)) {
      throw new Error(`Unknown container cookieStoreId: ${cookieStoreId}`);
    }
    const tabId = this.#nextTabId++;
    const tab = {
      tabId,
      url: String(url),
      html: String(html || `<html><head><title>${url}</title></head><body><main><h1>${url}</h1></main></body></html>`),
      cookieStoreId,
      active: Boolean(active),
      discarded: false,
      lastActivityMs: Date.now(),
      refs: new EphemeralRefRegistry(),
      lastSnapshot: null,
    };
    this.#tabs.set(tabId, tab);
    this.#enforceTabMemoryBudget(tabId);
    return tab;
  }

  #enforceTabMemoryBudget(protectedTabId = null) {
    const activeLoaded = [...this.#tabs.values()]
      .filter(t => !t.discarded && t.tabId !== protectedTabId)
      .sort((a, b) => a.lastActivityMs - b.lastActivityMs);
    const excess = (activeLoaded.length + (protectedTabId ? 1 : 0)) - this.#maxActiveTabs;
    for (let i = 0; i < excess; i++) {
      const victim = activeLoaded[i];
      if (!victim) break;
      victim.discarded = true;
      victim.lastSnapshot = null;
      victim.refs.reset();
    }
  }

  #getTab(tabId) {
    const tab = this.#tabs.get(Number(tabId));
    if (!tab) throw new Error(`Tab ${tabId} not found`);
    return tab;
  }

  #cookieKey(storeId, domain, pathName, name) {
    return `${storeId}|${domain}|${pathName}|${name}`;
  }

  async handleJsonRpc(rawMsg) {
    const check = validateIncomingRequest(rawMsg);
    if (!check.ok) {
      return createErrorResponse(rawMsg?.id ?? null, check.code, check.message);
    }
    const perm = this.#policy.canInvoke(check.method, check.params);
    if (!perm.allowed) {
      return createErrorResponse(check.id, ERROR_CODES.PERMISSION_DENIED, perm.reason);
    }
    try {
      const result = await this.invoke(check.method, check.params);
      return createResponse(check.id, result);
    } catch (err) {
      const code = typeof err?.rpcCode === 'number' ? err.rpcCode : ERROR_CODES.INTERNAL_ERROR;
      return createErrorResponse(check.id, code, err instanceof Error ? err.message : String(err), err?.rpcData);
    }
  }

  async invoke(method, params = {}) {
    switch (method) {
      case METHODS.HEALTH:
        return {
          ok: true,
          protocolVersion: PROTOCOL_VERSION,
          engine: 'gecko-native-contract',
          devToolsAttached: false,
          cdpAttached: false,
          activeTabs: this.#tabs.size,
          containers: this.#containers.size,
        };

      case METHODS.MEMORY_STATS: {
        const mem = process.memoryUsage();
        let activeRefCount = 0;
        let cachedSnapshots = 0;
        let discardedTabs = 0;
        for (const t of this.#tabs.values()) {
          activeRefCount += t.refs.size;
          if (t.lastSnapshot) cachedSnapshots++;
          if (t.discarded) discardedTabs++;
        }
        return {
          rssBytes: mem.rss,
          heapUsedBytes: mem.heapUsed,
          heapTotalBytes: mem.heapTotal,
          tabsTotal: this.#tabs.size,
          tabsDiscarded: discardedTabs,
          maxActiveTabs: this.#maxActiveTabs,
          cachedSnapshots,
          activeRefCount,
          har: this.#har.stats(),
          agentRunner: this.#agentRunner.stats(),
        };
      }

      case METHODS.MEMORY_GC_TABS: {
        const idleMs = Number(params.idleMs ?? 60_000);
        const now = Date.now();
        const discarded = [];
        for (const t of this.#tabs.values()) {
          if (!t.discarded && !t.active && (now - t.lastActivityMs >= idleMs)) {
            t.discarded = true;
            t.lastSnapshot = null;
            t.refs.reset();
            discarded.push(t.tabId);
          }
        }
        return { discarded, remainingLoaded: [...this.#tabs.values()].filter(t => !t.discarded).length };
      }

      case METHODS.TABS_LIST:
        return [...this.#tabs.values()].map(t => ({
          tabId: t.tabId,
          url: t.url,
          cookieStoreId: t.cookieStoreId,
          active: t.active,
          discarded: t.discarded,
          snapshotEpoch: t.refs.epoch,
        }));

      case METHODS.TABS_OPEN: {
        const tab = this.#createTabInternal({
          url: params.url ?? 'about:blank',
          html: params.html ?? '',
          cookieStoreId: params.cookieStoreId ?? 'firefox-default',
          active: Boolean(params.active ?? false), // Background focus-free by default!
        });
        return {
          tabId: tab.tabId,
          url: tab.url,
          cookieStoreId: tab.cookieStoreId,
          active: tab.active,
          backgroundMode: !tab.active,
        };
      }

      case METHODS.TABS_CLOSE: {
        const tab = this.#getTab(params.tabId);
        // Zero-leak teardown: immediately clear WeakMap refs, cached snapshot, and tab HAR optional
        tab.refs.reset();
        tab.lastSnapshot = null;
        this.#tabs.delete(tab.tabId);
        if (params.clearHar) this.#har.clear({ tabId: tab.tabId });
        return { closed: true, tabId: tab.tabId };
      }

      case METHODS.TABS_NAVIGATE: {
        const tab = this.#getTab(params.tabId);
        tab.url = String(params.url ?? tab.url);
        if (params.html !== undefined) tab.html = String(params.html);
        tab.discarded = false;
        tab.lastActivityMs = Date.now();
        // Zero-leak navigation invariant: invalidate all previous DOM refs!
        tab.refs.reset();
        if (params.recordHar !== false) {
          this.#har.record({
            tabId: tab.tabId,
            cookieStoreId: tab.cookieStoreId,
            method: 'GET',
            url: tab.url,
            status: Number(params.status ?? 200),
            statusText: params.status === 503 ? 'Service Unavailable' : 'OK',
            time: Number(params.durationMs ?? 18.5),
            responseMimeType: 'text/html',
            responseBody: tab.html,
          });
        }
        return { tabId: tab.tabId, url: tab.url, refEpoch: tab.refs.epoch };
      }

      case METHODS.TABS_HANDOFF_HUMAN: {
        const tab = this.#getTab(params.tabId);
        tab.active = true;
        tab.discarded = false;
        tab.lastActivityMs = Date.now();
        const entry = {
          tabId: tab.tabId,
          url: tab.url,
          reason: String(params.reason ?? 'Human review or interactive authentication requested'),
          surfacedAt: new Date().toISOString(),
        };
        this.#humanHandoffLog.push(entry);
        if (this.#humanHandoffLog.length > 50) this.#humanHandoffLog.shift();
        return { surfaced: true, ...entry };
      }

      case METHODS.PAGE_READ: {
        const tab = this.#getTab(params.tabId);
        tab.discarded = false;
        tab.lastActivityMs = Date.now();
        const html = params.htmlOverride !== undefined ? String(params.htmlOverride) : tab.html;
        const ariaCheck = buildAriaSnapshot(html, { url: tab.url, maxNodes: 10 });
        const result = extractReadableMarkdown(html, {
          url: tab.url,
          maxChars: params.maxChars,
          keepChrome: params.keepChrome,
        });
        return { tabId: tab.tabId, humanGate: ariaCheck.humanGate, ...result };
      }

      case METHODS.PAGE_SNAPSHOT: {
        const tab = this.#getTab(params.tabId);
        tab.discarded = false;
        tab.lastActivityMs = Date.now();
        const html = params.htmlOverride !== undefined ? String(params.htmlOverride) : tab.html;
        const epoch = tab.refs.reset();
        const snap = buildAriaSnapshot(html, {
          url: tab.url,
          maxNodes: params.maxNodes,
          includeHidden: params.includeHidden,
          snapshotVersion: epoch,
        });
        for (const node of snap.nodes) {
          tab.refs.bind(node.ref, node);
        }
        tab.lastSnapshot = snap;
        return { tabId: tab.tabId, ...snap };
      }

      case METHODS.PAGE_DIFF: {
        const tab = this.#getTab(params.tabId);
        tab.discarded = false;
        tab.lastActivityMs = Date.now();
        const prev = tab.lastSnapshot;
        const html = params.htmlOverride !== undefined ? String(params.htmlOverride) : tab.html;
        const epoch = tab.refs.reset();
        const next = buildAriaSnapshot(html, {
          url: tab.url,
          maxNodes: params.maxNodes,
          includeHidden: params.includeHidden,
          snapshotVersion: epoch,
        });
        for (const node of next.nodes) {
          tab.refs.bind(node.ref, node);
        }
        tab.lastSnapshot = next;
        const diff = diffAriaSnapshots(prev, next);
        return { tabId: tab.tabId, humanGate: next.humanGate, ...diff };
      }

      case METHODS.PAGE_ACT: {
        const tab = this.#getTab(params.tabId);
        tab.lastActivityMs = Date.now();
        const resolved = tab.refs.resolve(params.ref, params.expectedVersion);
        if (!resolved.ok) {
          const err = new Error(resolved.reason);
          err.rpcCode = ERROR_CODES.STALE_REF;
          throw err;
        }
        const node = resolved.target;
        if (node.obscuredBy) {
          const err = new Error(`Element ${node.ref} ("${node.label}") is obscured by "${node.obscuredBy}"`);
          err.rpcCode = ERROR_CODES.ELEMENT_OBSCURED;
          err.rpcData = { ref: node.ref, obscuredBy: node.obscuredBy };
          throw err;
        }
        if (node.hidden || node.disabled) {
          const err = new Error(`Element ${node.ref} ("${node.label}") is ${node.disabled ? 'disabled' : 'hidden'}`);
          err.rpcCode = ERROR_CODES.ELEMENT_NOT_ACTIONABLE;
          err.rpcData = { ref: node.ref, disabled: node.disabled, hidden: node.hidden };
          throw err;
        }
        const action = String(params.action ?? 'click');
        if (action === 'fill') {
          node.value = String(params.value ?? '');
          return { ok: true, tabId: tab.tabId, ref: node.ref, action, value: node.value };
        }
        if (action === 'click') {
          return { ok: true, tabId: tab.tabId, ref: node.ref, action, label: node.label };
        }
        throw new Error(`Unsupported page.act action: ${action}`);
      }

      case METHODS.CONTAINERS_LIST:
        return [...this.#containers.values()];

      case METHODS.CONTAINERS_CREATE: {
        const name = String(params.name ?? '').trim();
        if (!name) throw new Error('Container name is required');
        while (this.#containers.has(`firefox-container-${this.#nextContainerIdx}`)) {
          this.#nextContainerIdx++;
        }
        const cookieStoreId = `firefox-container-${this.#nextContainerIdx++}`;
        const created = {
          cookieStoreId,
          name,
          color: String(params.color ?? 'blue'),
          icon: String(params.icon ?? 'circle'),
        };
        this.#containers.set(cookieStoreId, created);
        return created;
      }

      case METHODS.CONTAINERS_REMOVE: {
        const id = String(params.cookieStoreId ?? '');
        if (id === 'firefox-default') throw new Error('Cannot remove firefox-default container');
        const existed = this.#containers.delete(id);
        for (const [k, c] of this.#cookies.entries()) {
          if (c.cookieStoreId === id) this.#cookies.delete(k);
        }
        return { removed: existed, cookieStoreId: id };
      }

      case METHODS.COOKIES_LIST: {
        const domain = params.domain ? String(params.domain).toLowerCase() : null;
        const storeId = params.cookieStoreId ? String(params.cookieStoreId) : null;
        return [...this.#cookies.values()].filter(c =>
          (storeId === null || c.cookieStoreId === storeId)
          && (domain === null || c.domain.toLowerCase() === domain || c.domain.toLowerCase().endsWith(`.${domain}`)),
        );
      }

      case METHODS.COOKIES_SET: {
        const storeId = String(params.cookieStoreId ?? 'firefox-default');
        if (!this.#containers.has(storeId)) throw new Error(`Unknown container: ${storeId}`);
        const cookie = {
          name: String(params.name ?? ''),
          value: String(params.value ?? ''),
          domain: String(params.domain ?? ''),
          path: String(params.path ?? '/'),
          httpOnly: Boolean(params.httpOnly ?? false),
          secure: Boolean(params.secure ?? true),
          cookieStoreId: storeId,
        };
        if (!cookie.name || !cookie.domain) throw new Error('Cookie name and domain are required');
        this.#cookies.set(this.#cookieKey(storeId, cookie.domain, cookie.path, cookie.name), cookie);
        return cookie;
      }

      case METHODS.COOKIES_REMOVE: {
        const storeId = String(params.cookieStoreId ?? 'firefox-default');
        const domain = String(params.domain ?? '');
        const pathName = String(params.path ?? '/');
        const name = String(params.name ?? '');
        const removed = this.#cookies.delete(this.#cookieKey(storeId, domain, pathName, name));
        return { removed, name, domain, cookieStoreId: storeId };
      }

      case METHODS.PREFS_GET: {
        const name = String(params.name ?? '');
        const entry = this.#prefs.get(name);
        return entry ? { name, exists: true, ...entry } : { name, exists: false, type: 'invalid', value: null };
      }

      case METHODS.PREFS_SET: {
        const name = String(params.name ?? '');
        if (!name) throw new Error('Preference name is required');
        const previous = this.#prefs.get(name) ?? { type: 'invalid', value: null };
        if (params.value === null) {
          this.#prefs.delete(name);
          return { name, previous, current: { type: 'invalid', value: null } };
        }
        const type = typeof params.value === 'boolean' ? 'bool' : Number.isInteger(params.value) ? 'int' : 'string';
        const current = { type, value: type === 'string' ? String(params.value) : params.value };
        this.#prefs.set(name, current);
        return { name, previous, current };
      }

      case METHODS.PREFS_SNAPSHOT: {
        const prefix = String(params.prefix ?? '');
        const snapId = `pref-snap-${this.#prefSnapshots.size + 1}`;
        const items = [];
        const saved = new Map();
        for (const [k, v] of this.#prefs.entries()) {
          if (!prefix || k.startsWith(prefix)) {
            items.push({ name: k, ...v });
            saved.set(k, { ...v });
          }
        }
        this.#prefSnapshots.set(snapId, saved);
        if (this.#prefSnapshots.size > 20) {
          const oldestKey = this.#prefSnapshots.keys().next().value;
          if (oldestKey) this.#prefSnapshots.delete(oldestKey);
        }
        return { snapshotId: snapId, count: items.length, prefs: items };
      }

      case METHODS.PREFS_RESTORE: {
        const saved = this.#prefSnapshots.get(String(params.snapshotId ?? ''));
        if (!saved) throw new Error(`Unknown preference snapshot: ${params.snapshotId}`);
        for (const [k, v] of saved.entries()) {
          this.#prefs.set(k, { ...v });
        }
        return { restored: true, snapshotId: params.snapshotId, count: saved.size };
      }

      case METHODS.ADDONS_LIST:
        return [...this.#addons.values()];

      case METHODS.ADDONS_INSTALL: {
        const id = String(params.id ?? `local-${this.#addons.size + 1}@floorp.local`);
        const addon = {
          id,
          name: String(params.name ?? id),
          version: String(params.version ?? '1.0.0'),
          enabled: true,
          temporary: Boolean(params.temporary ?? false),
          sourcePath: String(params.filePath ?? ''),
        };
        this.#addons.set(id, addon);
        return addon;
      }

      case METHODS.ADDONS_SET_ENABLED: {
        const addon = this.#addons.get(String(params.addonId ?? ''));
        if (!addon) throw new Error(`Add-on not found: ${params.addonId}`);
        addon.enabled = Boolean(params.enabled);
        return addon;
      }

      case METHODS.ADDONS_UNINSTALL: {
        const id = String(params.addonId ?? '');
        if (id === 'agent-native@floorp.local') {
          throw new Error('Refusing to uninstall active control-plane add-on via self-RPC');
        }
        const uninstalled = this.#addons.delete(id);
        return { id, uninstalled };
      }

      case METHODS.HAR_CONFIGURE:
        return this.#har.configure(params);

      case METHODS.HAR_EXPORT:
        return this.#har.exportHar(params);

      case METHODS.HAR_CLEAR:
        return this.#har.clear(params);

      case METHODS.HAR_STATS:
        return this.#har.stats();

      case METHODS.AGENT_RUN:
        return this.#agentRunner.runTask(params);

      case METHODS.AGENT_STATUS:
        return this.#agentRunner.getStatus(params.runId);

      case METHODS.AGENT_CANCEL:
        return this.#agentRunner.cancel(params.runId);

      default:
        throw new Error(`Unsupported method: ${method}`);
    }
  }

  recordExternalHarEntry(entry) {
    return this.#har.record(entry);
  }

  getHumanHandoffs() {
    return [...this.#humanHandoffLog];
  }
}
