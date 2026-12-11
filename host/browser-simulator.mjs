/**
 * Offline Node.js Simulator Runtime implementing the Gecko Agent-Native JSON-RPC contract.
 * Enforces container scope where targets resolve, password redaction, NaN-proof bounds,
 * monotonic preference snapshot IDs, non-mutating peek/list endpoints, and UNC/allowlist path validation.
 */

import { existsSync, lstatSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { BoundedHarRingBuffer } from '../har-buffer/ring-buffer.mjs';
import {
  ALL_CAPABILITIES,
  createCapabilityPolicy,
  isPathWithinRoots,
  normalizeCookieParams,
} from '../protocol/capabilities.mjs';
import {
  clampFiniteInt,
  createErrorResponse,
  createResponse,
  ERROR_CODES,
  MAX_RAW_HTML_BYTES,
  MAX_SCREENSHOT_BYTES,
  MAX_UPLOAD_FILE_BYTES,
  MAX_UPLOAD_FILES,
  MAX_UPLOAD_TOTAL_BYTES,
  METHODS,
  PROTOCOL_VERSION,
  validateIncomingRequest,
} from '../protocol/schema.mjs';
import { buildAriaSnapshot, EphemeralRefRegistry } from '../snapshot-engine/aria-tree.mjs';
import { diffAriaSnapshots } from '../snapshot-engine/diff-engine.mjs';
import { extractReadableMarkdown } from '../snapshot-engine/readability.mjs';
import { createSemanticAnchor, extractOrigin, extractOriginPath } from '../routines/anchor.mjs';
import { ROUTINE_METHODS, RoutineEngine } from '../routines/index.mjs';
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
      <input type="checkbox" name="dryrun" aria-label="Dry run only">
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

const SIM_PNG_1X1_BASE64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
const SIM_JPEG_1X1_BASE64 = '/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';

function validateUploadFiles(files, allowedUploadDirs = []) {
  if (!Array.isArray(allowedUploadDirs) || allowedUploadDirs.length === 0) {
    const err = new Error('File upload blocked: configure allowedUploadDirs (--allow-upload-dir) before using page.upload');
    err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
    throw err;
  }
  if (!Array.isArray(files) || files.length === 0) {
    const err = new Error('page.upload requires a non-empty array of local file paths');
    err.rpcCode = ERROR_CODES.INVALID_PARAMS;
    throw err;
  }
  if (files.length > MAX_UPLOAD_FILES) {
    const err = new Error(`page.upload supports at most ${MAX_UPLOAD_FILES} files per call`);
    err.rpcCode = ERROR_CODES.INVALID_PARAMS;
    throw err;
  }
  const canonicalRoots = allowedUploadDirs.map((root) => {
    const r = path.resolve(String(root));
    try { return existsSync(r) ? realpathSync(r) : r; } catch { return r; }
  });
  const validated = [];
  let totalBytes = 0;
  for (const filePath of files) {
    if (typeof filePath !== 'string' || filePath.trim() === '' || filePath.includes('\0')) {
      const err = new Error('Upload filePath must be a non-empty local path without null bytes');
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    if (/^(?:\\\\|\/\/)/.test(filePath)) {
      const err = new Error('Upload filePath must be a local filesystem path (UNC/network/device paths are forbidden)');
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    const isAbs = process.platform === 'win32' ? /^[A-Za-z]:[\\/]/.test(filePath) : filePath.startsWith('/');
    if (!isAbs) {
      const err = new Error('Upload filePath must be an absolute local path');
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    const segments = process.platform === 'win32' ? filePath.split(/[\\/]/) : filePath.split('/');
    if (segments.includes('..')) {
      const err = new Error('Upload filePath must not contain parent-directory traversal ("..")');
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    const resolved = path.resolve(filePath);
    if (!existsSync(resolved)) {
      const err = new Error(`Upload filePath does not exist: ${filePath}`);
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    if (lstatSync(resolved).isSymbolicLink()) {
      const err = new Error('Upload filePath must not be a symbolic link');
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    const canonicalTarget = realpathSync(resolved);
    if (!isPathWithinRoots(canonicalTarget, canonicalRoots)) {
      const err = new Error('Upload filePath is outside operator-configured allowedUploadDirs');
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    const st = statSync(canonicalTarget);
    if (!st.isFile()) {
      const err = new Error('Upload filePath must reference a regular file');
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    if (st.size > MAX_UPLOAD_FILE_BYTES) {
      const err = new Error(`Upload file "${path.basename(canonicalTarget)}" (${st.size}B) exceeds max file size (${MAX_UPLOAD_FILE_BYTES}B)`);
      err.rpcCode = ERROR_CODES.INVALID_PARAMS;
      throw err;
    }
    totalBytes += st.size;
    if (totalBytes > MAX_UPLOAD_TOTAL_BYTES) {
      const err = new Error(`Total upload size (${totalBytes}B) exceeds ceiling (${MAX_UPLOAD_TOTAL_BYTES}B)`);
      err.rpcCode = ERROR_CODES.INVALID_PARAMS;
      throw err;
    }
    validated.push({ name: path.basename(canonicalTarget), size: st.size, type: 'application/octet-stream' });
  }
  return validated;
}

function validateAddonPath(filePath, temporary, allowedAddonDirs = []) {
  if (typeof filePath !== 'string' || filePath.trim() === '' || filePath.includes('\0')) {
    throw new Error('Add-on filePath must be a non-empty local path without null bytes');
  }
  if (/^(?:\\\\|\/\/)/.test(filePath)) {
    throw new Error('Add-on filePath must be a local filesystem path (UNC/network/device paths are forbidden)');
  }
  const segments = process.platform === 'win32' ? filePath.split(/[\\/]/) : filePath.split('/');
  if (segments.includes('..')) {
    throw new Error('Add-on filePath must not contain parent-directory traversal ("..")');
  }
  if (!temporary && !/\.xpi$/i.test(filePath)) {
    throw new Error('Permanent add-on installation requires a .xpi package path');
  }
  if (allowedAddonDirs.length > 0) {
    let canonicalTarget = path.resolve(filePath);
    if (existsSync(canonicalTarget)) {
      if (lstatSync(canonicalTarget).isSymbolicLink()) {
        throw new Error('Add-on filePath must not be a symbolic link');
      }
      canonicalTarget = realpathSync(canonicalTarget);
    }
    const canonicalRoots = allowedAddonDirs.map((root) => {
      const r = path.resolve(String(root));
      try {
        return existsSync(r) ? realpathSync(r) : r;
      } catch {
        return r;
      }
    });
    if (!isPathWithinRoots(canonicalTarget, canonicalRoots)) {
      throw new Error('Add-on filePath is outside operator-configured allowedAddonDirs');
    }
  }
}

function parseDomainAndPath(params) {
  let domain = typeof params.domain === 'string' ? params.domain : '';
  let pathName = typeof params.path === 'string' && params.path ? params.path : '/';
  if ((!domain || !params.path) && typeof params.url === 'string' && params.url) {
    try {
      const u = new URL(params.url);
      if (!domain) domain = u.hostname;
      if (!params.path) pathName = u.pathname || '/';
    } catch {
      // Fall through to validation
    }
  }
  return { domain, pathName };
}

export class FloorpNativeRuntime {
  #policy;
  #har;
  #agentRunner;
  #routineEngine;
  #nextTabId = 1;
  #nextWindowId = 1;
  #nextContainerIdx = 1;
  #nextPrefSnapId = 1;
  #tabs = new Map();
  #containers = new Map();
  #cookies = new Map();
  #prefs = new Map(); // name -> { type, value, hasUserValue, isLocked }
  #prefSnapshots = new Map();
  #addons = new Map();
  #humanHandoffLog = [];
  #maxActiveTabs;
  #routinesPersistent = false;

  constructor(options = {}) {
    this.#policy = options.policy ?? createCapabilityPolicy(ALL_CAPABILITIES);
    this.#har = new BoundedHarRingBuffer(options.harOptions);
    this.#maxActiveTabs = clampFiniteInt(options.maxActiveTabs, 16, 2, 256, 'maxActiveTabs');
    this.#routinesPersistent = Boolean(typeof options.routinesFile === 'string' && options.routinesFile.trim());
    this.#agentRunner = new EmbeddedAgentRunner(
      (method, params) => this.#dispatchPolicyChecked(method, params),
      { maxHistory: options.maxAgentHistory ?? 100, planner: options.planner },
    );
    this.#routineEngine = new RoutineEngine(
      (method, params) => this.#dispatchPolicyChecked(method, params),
      {
        routinesFile: options.routinesFile,
        healer: options.healer,
        maxRoutines: options.maxRoutines,
      },
    );

    this.#containers.set('firefox-default', { cookieStoreId: 'firefox-default', name: 'Default', color: 'toolbar', icon: 'circle' });
    this.#containers.set('firefox-container-1', { cookieStoreId: 'firefox-container-1', name: 'Agent Sandbox', color: 'blue', icon: 'briefcase' });
    this.#containers.set('firefox-container-2', { cookieStoreId: 'firefox-container-2', name: 'Work Ops', color: 'green', icon: 'fingerprint' });

    this.#prefs.set('extensions.experiments.enabled', { type: 'bool', value: true, hasUserValue: true, isLocked: false });
    this.#prefs.set('privacy.userContext.enabled', { type: 'bool', value: true, hasUserValue: false, isLocked: false });
    this.#prefs.set('browser.tabs.unloadOnLowMemory', { type: 'bool', value: true, hasUserValue: false, isLocked: false });
    this.#prefs.set('network.http.max-persistent-connections-per-server', { type: 'int', value: 6, hasUserValue: false, isLocked: false });
    this.#prefs.set('floorp.agent.tokenMode', { type: 'string', value: 'read', hasUserValue: true, isLocked: false });

    this.#addons.set('agent-native@floorp.local', {
      id: 'agent-native@floorp.local',
      name: 'Gecko Agent-Native Control Layer',
      version: PROTOCOL_VERSION,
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
      // Seed initial @eN snapshot once at startup so read-only dashboard inspection displays live refs
      const initialSnap = buildAriaSnapshot(tab.html, { url: tab.url, snapshotVersion: tab.refs.reset() });
      for (const node of initialSnap.nodes) tab.refs.bind(node.ref, node);
      tab.lastSnapshot = initialSnap;
      this.#routineEngine.observePage({
        url: tab.url,
        cookieStoreId: tab.cookieStoreId,
        viewMode: 'act',
        humanGate: initialSnap.humanGate,
        snapshot: initialSnap,
      });

      // Seed one compiled demo routine on the Ops Portal so users can immediately inspect & test self-healing
      const selectNode = initialSnap.nodes.find(n => n.name === 'status');
      const dryRunNode = initialSnap.nodes.find(n => n.name === 'dryrun');
      const replayNode = initialSnap.nodes.find(n => n.label === 'Replay selected');
      if (selectNode && dryRunNode && replayNode) {
        this.#routineEngine.store.save({
          id: 'replay-failed-webhooks',
          name: 'Replay Failed Checkout Webhooks (Dry Run)',
          description: 'Zero-LLM compiled workflow: filter by status, enable dry-run guard, trigger replay, and capture scrubbed HAR.',
          urlPattern: 'https://ops.example.test/orders',
          cookieStoreId: 'firefox-container-1',
          steps: [
            { id: 's1', kind: 'act', action: 'select', valueParam: 'status', defaultValue: 'failed', anchor: createSemanticAnchor(selectNode, initialSnap) },
            { id: 's2', kind: 'act', action: 'check', anchor: createSemanticAnchor(dryRunNode, initialSnap) },
            { id: 's3', kind: 'act', action: 'click', anchor: createSemanticAnchor(replayNode, initialSnap) },
            { id: 's4', kind: 'harExport', scrubSecrets: true, outputKey: 'har' },
          ],
        }, { skipPersist: true, reason: 'demo-seed' });
      }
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

  #createTabInternal({ url = 'about:blank', html = '', cookieStoreId = 'firefox-default', active = false, windowId = 1 }) {
    if (!this.#containers.has(cookieStoreId)) {
      throw new Error(`Unknown container cookieStoreId: ${cookieStoreId}`);
    }
    const tabId = this.#nextTabId++;
    const tab = {
      tabId,
      windowId,
      url: String(url),
      html: String(html || `<html><head><title>${url}</title></head><body><main><h1>${url}</h1></main></body></html>`),
      cookieStoreId,
      active: Boolean(active),
      discarded: false,
      scrollY: 0,
      lastActivityMs: Date.now(),
      refs: new EphemeralRefRegistry(),
      lastSnapshot: null,
    };
    this.#tabs.set(tabId, tab);
    this.#enforceTabMemoryBudget(tabId);
    return tab;
  }

  #discardTabInternal(tab) {
    tab.discarded = true;
    tab.lastSnapshot = null;
    tab.html = ''; // Release retained HTML string on discard (zero unbounded discarded-tab leak)
    tab.refs.reset();
  }

  #enforceTabMemoryBudget(protectedTabId = null) {
    const activeLoaded = [...this.#tabs.values()]
      .filter(t => !t.discarded && t.tabId !== protectedTabId)
      .sort((a, b) => a.lastActivityMs - b.lastActivityMs);
    const excess = (activeLoaded.length + (protectedTabId ? 1 : 0)) - this.#maxActiveTabs;
    for (let i = 0; i < excess; i++) {
      const victim = activeLoaded[i];
      if (!victim) break;
      this.#discardTabInternal(victim);
    }
  }

  #getTab(tabId) {
    const tab = this.#tabs.get(Number(tabId));
    if (!tab) throw new Error(`Tab ${tabId} not found`);
    if (!this.#policy.isContainerAllowed(tab.cookieStoreId)) {
      const err = new Error(`Tab ${tab.tabId} belongs to container "${tab.cookieStoreId}" outside session scope`);
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    return tab;
  }

  #cookieKey(storeId, domain, pathName, name) {
    return `${storeId}|${domain}|${pathName}|${name}`;
  }

  async #dispatchPolicyChecked(method, params = {}) {
    const perm = this.#policy.canInvoke(method, params);
    if (!perm.allowed) {
      const err = new Error(perm.reason);
      err.rpcCode = perm.code ?? ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
    return this.invoke(method, perm.normalizedParams ?? params);
  }

  async handleJsonRpc(rawMsg) {
    const check = validateIncomingRequest(rawMsg);
    if (!check.ok) {
      return createErrorResponse(rawMsg?.id ?? null, check.code, check.message);
    }
    const perm = this.#policy.canInvoke(check.method, check.params);
    if (!perm.allowed) {
      return createErrorResponse(check.id, perm.code ?? ERROR_CODES.PERMISSION_DENIED, perm.reason);
    }
    try {
      const result = await this.invoke(check.method, perm.normalizedParams ?? check.params);
      return createResponse(check.id, result);
    } catch (err) {
      const code = typeof err?.rpcCode === 'number' ? err.rpcCode : ERROR_CODES.INTERNAL_ERROR;
      return createErrorResponse(check.id, code, err instanceof Error ? err.message : String(err), err?.rpcData);
    }
  }

  async invoke(method, params = {}) {
    const allowedContainers = this.#policy.getAllowedContainerIds();

    switch (method) {
      case METHODS.HEALTH:
        return {
          ok: true,
          protocolVersion: PROTOCOL_VERSION,
          engine: 'gecko-native-simulator',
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
          if (!this.#policy.isContainerAllowed(t.cookieStoreId)) continue;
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
          routines: this.#routineEngine.stats(),
        };
      }

      case METHODS.MEMORY_GC_TABS: {
        const idleMs = clampFiniteInt(params.idleMs, 60_000, 0, 86_400_000, 'idleMs');
        const now = Date.now();
        const discarded = [];
        for (const t of this.#tabs.values()) {
          if (!this.#policy.isContainerAllowed(t.cookieStoreId)) continue;
          if (!t.discarded && !t.active && (now - t.lastActivityMs >= idleMs)) {
            this.#discardTabInternal(t);
            discarded.push(t.tabId);
          }
        }
        return { discarded, remainingLoaded: [...this.#tabs.values()].filter(t => !t.discarded).length };
      }

      case METHODS.TABS_LIST:
        return [...this.#tabs.values()]
          .filter(t => this.#policy.isContainerAllowed(t.cookieStoreId))
          .map(t => ({
            tabId: t.tabId,
            windowId: t.windowId,
            url: t.url,
            cookieStoreId: t.cookieStoreId,
            active: t.active,
            discarded: t.discarded,
            snapshotEpoch: t.refs.epoch,
          }));

      case METHODS.TABS_OPEN: {
        const storeId = params.cookieStoreId ?? 'firefox-default';
        if (!this.#policy.isContainerAllowed(storeId)) {
          const err = new Error(`Container "${storeId}" is outside session scope`);
          err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
          throw err;
        }
        const tab = this.#createTabInternal({
          url: params.url ?? 'about:blank',
          html: params.html ?? '',
          cookieStoreId: storeId,
          active: Boolean(params.active ?? false),
        });
        return {
          tabId: tab.tabId,
          windowId: tab.windowId,
          url: tab.url,
          cookieStoreId: tab.cookieStoreId,
          active: tab.active,
          backgroundMode: !tab.active,
        };
      }

      case METHODS.TABS_OPEN_BG_WINDOW: {
        const storeId = params.cookieStoreId ?? 'firefox-default';
        if (!this.#policy.isContainerAllowed(storeId)) {
          const err = new Error(`Container "${storeId}" is outside session scope`);
          err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
          throw err;
        }
        const windowId = ++this.#nextWindowId;
        const tab = this.#createTabInternal({
          url: params.url ?? 'about:blank',
          html: params.html ?? '',
          cookieStoreId: storeId,
          active: false,
          windowId,
        });
        return { windowId, tabId: tab.tabId, minimized: true, focused: false, cookieStoreId: tab.cookieStoreId };
      }

      case METHODS.TABS_CLOSE: {
        const tab = this.#getTab(params.tabId);
        tab.refs.reset();
        tab.lastSnapshot = null;
        tab.html = '';
        this.#tabs.delete(tab.tabId);
        if (params.clearHar) this.#har.clear({ tabId: tab.tabId, allowedContainerIds: allowedContainers });
        return { closed: true, tabId: tab.tabId };
      }

      case METHODS.TABS_NAVIGATE: {
        const tab = this.#getTab(params.tabId);
        tab.url = String(params.url ?? tab.url);
        if (params.html !== undefined) tab.html = String(params.html);
        tab.discarded = false;
        tab.lastActivityMs = Date.now();
        tab.refs.reset();
        tab.lastSnapshot = null; // Clear previous page snapshot on navigation!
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
        this.#routineEngine.observeAction({
          kind: 'navigate',
          tabId: tab.tabId,
          cookieStoreId: tab.cookieStoreId,
          url: tab.url,
        });
        return { tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, url: tab.url, refEpoch: tab.refs.epoch };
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
        if (params.passive) {
          if (tab.discarded) {
            return { mode: 'read', tabId: tab.tabId, unavailable: true, discarded: true, markdown: '(Tab is discarded/hibernated)', savings: null };
          }
          const html = params.htmlOverride !== undefined ? String(params.htmlOverride) : tab.html;
          const ariaCheck = buildAriaSnapshot(html, { url: tab.url, maxNodes: 10 });
          const result = extractReadableMarkdown(html, { url: tab.url, maxChars: params.maxChars, keepChrome: params.keepChrome });
          return { tabId: tab.tabId, humanGate: ariaCheck.humanGate, ...result };
        }
        tab.discarded = false;
        tab.lastActivityMs = Date.now();
        const html = params.htmlOverride !== undefined ? String(params.htmlOverride) : tab.html;
        const ariaCheck = buildAriaSnapshot(html, { url: tab.url, maxNodes: 10 });
        const result = extractReadableMarkdown(html, {
          url: tab.url,
          maxChars: params.maxChars,
          keepChrome: params.keepChrome,
        });
        this.#routineEngine.observePage({
          url: tab.url,
          cookieStoreId: tab.cookieStoreId,
          viewMode: 'read',
          humanGate: ariaCheck.humanGate,
        });
        this.#routineEngine.observeAction({
          kind: 'read',
          tabId: tab.tabId,
          cookieStoreId: tab.cookieStoreId,
          url: tab.url,
        });
        return { tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, humanGate: ariaCheck.humanGate, ...result };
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
        this.#routineEngine.observePage({
          url: tab.url,
          cookieStoreId: tab.cookieStoreId,
          viewMode: 'act',
          humanGate: snap.humanGate,
          snapshot: snap,
        });
        return { tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ...snap };
      }

      case METHODS.PAGE_PEEK_SNAPSHOT: {
        // Strictly passive read for workbench/diagnostics: NEVER wakes discarded tabs,
        // NEVER updates activity, and NEVER resets active @eN ref epochs!
        const tab = this.#getTab(params.tabId);
        if (tab.discarded) {
          return { mode: 'act', tabId: tab.tabId, unavailable: true, discarded: true, nodes: [], text: '(Tab is discarded/hibernated)', savings: null };
        }
        if (tab.lastSnapshot) {
          return { tabId: tab.tabId, ...tab.lastSnapshot };
        }
        return {
          mode: 'act',
          tabId: tab.tabId,
          cached: false,
          unavailable: true,
          nodes: [],
          text: '(No cached snapshot yet — run page.snapshot to capture live @eN refs)',
          savings: null,
        };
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
        return { tabId: tab.tabId, ...diff };
      }

      case METHODS.PAGE_RAW_HTML: {
        const tab = this.#getTab(params.tabId);
        tab.lastActivityMs = Date.now();
        const cap = clampFiniteInt(params.maxChars, MAX_RAW_HTML_BYTES, 1024, MAX_RAW_HTML_BYTES, 'maxChars');
        const truncated = tab.html.length > cap;
        return {
          mode: 'rawHtml',
          tabId: tab.tabId,
          url: tab.url,
          originalChars: tab.html.length,
          truncated,
          html: truncated ? tab.html.slice(0, cap) : tab.html,
        };
      }

      case METHODS.PAGE_SCREENSHOT: {
        const tab = this.#getTab(params.tabId);
        if (tab.discarded) {
          throw new Error(`Tab ${tab.tabId} is discarded/hibernated; wake or navigate before screenshot`);
        }
        tab.lastActivityMs = Date.now();
        const format = params.format === undefined ? 'jpeg' : String(params.format).toLowerCase();
        if (format !== 'jpeg' && format !== 'png') {
          const err = new TypeError(`Unsupported screenshot format "${format}" (expected "jpeg" or "png")`);
          err.rpcCode = ERROR_CODES.INVALID_PARAMS;
          throw err;
        }
        const quality = clampFiniteInt(params.quality, 80, 10, 100, 'quality');
        const maxBytes = clampFiniteInt(params.maxBytes, MAX_SCREENSHOT_BYTES, 16 * 1024, 820 * 1024, 'maxBytes');
        const rawScale = params.scale === undefined ? 1 : Number(params.scale);
        if (!Number.isFinite(rawScale) || typeof params.scale === 'boolean' || params.scale === null || params.scale === '') {
          const err = new TypeError('Invalid finite float for scale');
          err.rpcCode = ERROR_CODES.INVALID_PARAMS;
          throw err;
        }
        const scale = Math.min(2.0, Math.max(0.25, rawScale));
        if (params.rect !== undefined) {
          if (!params.rect || typeof params.rect !== 'object' || Array.isArray(params.rect)) {
            const err = new TypeError('Screenshot rect must be an object { x, y, width, height }');
            err.rpcCode = ERROR_CODES.INVALID_PARAMS;
            throw err;
          }
          clampFiniteInt(params.rect.x, 0, 0, 32_000, 'rect.x');
          clampFiniteInt(params.rect.y, 0, 0, 32_000, 'rect.y');
          clampFiniteInt(params.rect.width, 0, 1, 8192, 'rect.width');
          clampFiniteInt(params.rect.height, 0, 1, 8192, 'rect.height');
        }
        const data = format === 'png' ? SIM_PNG_1X1_BASE64 : SIM_JPEG_1X1_BASE64;
        const rawBytes = Buffer.from(data, 'base64').byteLength;
        if (data.length > maxBytes) {
          const err = new Error(`Captured screenshot exceeds transport budget (${maxBytes}B)`);
          err.rpcCode = ERROR_CODES.MESSAGE_TOO_LARGE;
          throw err;
        }
        return {
          mode: 'screenshot',
          tabId: tab.tabId,
          url: tab.url,
          title: tab.lastSnapshot?.title ?? '',
          cookieStoreId: tab.cookieStoreId,
          format,
          mimeType: format === 'png' ? 'image/png' : 'image/jpeg',
          encoding: 'base64',
          data,
          bytes: rawBytes,
          base64Bytes: data.length,
          width: 1,
          height: 1,
          scale,
          ...(format === 'jpeg' ? { quality } : {}),
          fullPage: Boolean(params.fullPage),
          clipped: Boolean(params.rect || params.fullPage),
          downscaled: false,
        };
      }

      case METHODS.PAGE_UPLOAD: {
        const tab = this.#getTab(params.tabId);
        tab.lastActivityMs = Date.now();
        const validatedFiles = validateUploadFiles(params.files, this.#policy.getAllowedUploadDirs());
        const resolved = tab.refs.resolve(params.ref, params.expectedVersion);
        if (!resolved.ok) {
          const err = new Error(resolved.reason);
          err.rpcCode = ERROR_CODES.STALE_REF;
          throw err;
        }
        const node = resolved.target;
        if (node.tag !== 'input' || String(node.inputType ?? '').toLowerCase() !== 'file') {
          const err = new Error(`page.upload requires an <input type="file"> control, not <${node.tag}>`);
          err.rpcCode = ERROR_CODES.INVALID_PARAMS;
          throw err;
        }
        if (node.disabled) {
          const err = new Error(`Element ${node.ref} is disabled`);
          err.rpcCode = ERROR_CODES.ELEMENT_NOT_ACTIONABLE;
          throw err;
        }
        node.uploadedFiles = validatedFiles;
        return {
          ok: true,
          tabId: tab.tabId,
          cookieStoreId: tab.cookieStoreId,
          ref: node.ref,
          action: 'upload',
          files: validatedFiles,
        };
      }

      case METHODS.PAGE_ACT: {
        const tab = this.#getTab(params.tabId);
        tab.lastActivityMs = Date.now();
        const action = String(params.action ?? 'click');
        if (action === 'scroll') {
          const delta = clampFiniteInt(params.deltaY, 480, -20_000, 20_000, 'deltaY');
          tab.scrollY = Math.max(0, tab.scrollY + delta);
          this.#routineEngine.observeAction({ kind: 'act', action: 'scroll', deltaY: delta, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, url: tab.url });
          return { ok: true, tabId: tab.tabId, action: 'scroll', scrollY: tab.scrollY };
        }
        if (action === 'clickAt') {
          const cx = clampFiniteInt(params.x, NaN, -20_000, 20_000, 'x');
          const cy = clampFiniteInt(params.y, NaN, -20_000, 20_000, 'y');
          const button = clampFiniteInt(params.button, 0, 0, 2, 'button');
          const clickCount = clampFiniteInt(params.clickCount, 1, 1, 2, 'clickCount');
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, action: 'clickAt', x: cx, y: cy, button, clickCount, targetTag: 'canvas' };
        }
        if (action === 'hover' && !params.ref) {
          const cx = clampFiniteInt(params.x, NaN, -20_000, 20_000, 'x');
          const cy = clampFiniteInt(params.y, NaN, -20_000, 20_000, 'y');
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, action: 'hover', x: cx, y: cy, targetTag: 'div' };
        }
        if (action === 'dragAndDrop') {
          const steps = clampFiniteInt(params.steps, 5, 1, 30, 'steps');
          if (params.ref || params.targetRef) {
            const src = tab.refs.resolve(params.ref, params.expectedVersion);
            if (!src.ok) { const err = new Error(src.reason); err.rpcCode = ERROR_CODES.STALE_REF; throw err; }
            const dst = tab.refs.resolve(params.targetRef, params.expectedVersion);
            if (!dst.ok) { const err = new Error(dst.reason); err.rpcCode = ERROR_CODES.STALE_REF; throw err; }
            return {
              ok: true,
              tabId: tab.tabId,
              cookieStoreId: tab.cookieStoreId,
              action: 'dragAndDrop',
              from: { x: 10, y: 10, ref: src.target.ref },
              to: { x: 120, y: 120, ref: dst.target.ref },
              steps,
            };
          }
          const fx = clampFiniteInt(params.fromX, NaN, -20_000, 20_000, 'fromX');
          const fy = clampFiniteInt(params.fromY, NaN, -20_000, 20_000, 'fromY');
          const tx = clampFiniteInt(params.toX, NaN, -20_000, 20_000, 'toX');
          const ty = clampFiniteInt(params.toY, NaN, -20_000, 20_000, 'toY');
          return {
            ok: true,
            tabId: tab.tabId,
            cookieStoreId: tab.cookieStoreId,
            action: 'dragAndDrop',
            from: { x: fx, y: fy },
            to: { x: tx, y: ty },
            steps,
          };
        }
        const resolved = tab.refs.resolve(params.ref, params.expectedVersion);
        if (!resolved.ok) {
          const err = new Error(resolved.reason);
          err.rpcCode = ERROR_CODES.STALE_REF;
          throw err;
        }
        const node = resolved.target;
        if (params.expectedOrigin && extractOrigin(tab.url) !== params.expectedOrigin) {
          const err = new Error('Document origin changed before action execution');
          err.rpcCode = ERROR_CODES.STALE_REF;
          throw err;
        }
        if (params.expectedUrl) {
          let expCanon = String(params.expectedUrl);
          let liveCanon = String(tab.url);
          try { expCanon = new URL(expCanon).href; } catch {}
          try { liveCanon = new URL(liveCanon).href; } catch {}
          if (liveCanon !== expCanon) {
            const err = new Error('Document URL (origin, path, query, or hash) changed before action execution');
            err.rpcCode = ERROR_CODES.STALE_REF;
            throw err;
          }
        }
        const livePassword = Boolean(node.redacted || node.inputType === 'password');
        if (params.expectedPassword !== undefined && livePassword !== Boolean(params.expectedPassword)) {
          const err = new Error('Target control password state changed before action execution');
          err.rpcCode = ERROR_CODES.STALE_REF;
          throw err;
        }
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
        const observeAct = (extra = {}) => this.#routineEngine.observeAction({
          kind: 'act',
          action,
          tabId: tab.tabId,
          cookieStoreId: tab.cookieStoreId,
          url: tab.url,
          node,
          snapshot: tab.lastSnapshot,
          ...extra,
        });
        const isSensitive = Boolean(params._sensitiveStep || params.expectedPassword || livePassword);
        if (action === 'fill') {
          if (isSensitive) {
            observeAct({ redacted: true });
            return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, redacted: true };
          }
          node.value = String(params.value ?? '');
          observeAct({ value: node.value });
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, value: node.value };
        }
        if (action === 'select') {
          if (isSensitive || (node.tag !== 'select' && node.role !== 'combobox' && node.role !== 'listbox')) {
            const err = new Error(`Action "select" requires a <select>/combobox control, not <${node.tag}>`);
            err.rpcCode = ERROR_CODES.INVALID_PARAMS;
            throw err;
          }
          node.value = String(params.value ?? '');
          observeAct({ value: node.value });
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, value: node.value };
        }
        if (action === 'check' || action === 'uncheck') {
          node.checked = action === 'check';
          observeAct();
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, checked: node.checked };
        }
        if (action === 'pressKey') {
          const key = String(params.key ?? 'Enter');
          observeAct({ key, ...(isSensitive ? { redacted: true } : {}) });
          return isSensitive
            ? { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, redacted: true }
            : { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, key };
        }
        if (action === 'click') {
          observeAct();
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, label: node.label };
        }
        if (action === 'doubleClick') {
          observeAct();
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, label: node.label };
        }
        if (action === 'hover') {
          return { ok: true, tabId: tab.tabId, cookieStoreId: tab.cookieStoreId, ref: node.ref, action, label: node.label };
        }
        throw new Error(`Unsupported page.act action: ${action}`);
      }

      case METHODS.PAGE_WAIT_FOR: {
        const tab = this.#getTab(params.tabId);
        const timeoutMs = clampFiniteInt(params.timeoutMs, 5000, 50, 30_000, 'timeoutMs');
        const urlContains = params.urlContains ? String(params.urlContains) : '';
        const textContains = params.textContains ? String(params.textContains).toLowerCase() : '';
        const roleFilter = params.role ? String(params.role).toLowerCase() : '';
        const labelContains = params.labelContains ? String(params.labelContains).toLowerCase() : '';

        const matchesNow = () => {
          if (urlContains && !String(tab.url ?? '').includes(urlContains)) return false;
          if (textContains) {
            const md = extractReadableMarkdown(tab.html, { url: tab.url, maxChars: 32_000 }).markdown.toLowerCase();
            if (!md.includes(textContains)) return false;
          }
          if (roleFilter || labelContains) {
            const snap = buildAriaSnapshot(tab.html, { url: tab.url, snapshotVersion: tab.refs.epoch });
            const found = snap.nodes.some(n =>
              n.actionable !== false
              && !n.hidden
              && !n.disabled
              && !n.obscuredBy
              && (!roleFilter || n.role === roleFilter)
              && (!labelContains || String(n.label ?? '').toLowerCase().includes(labelContains)),
            );
            if (!found) return false;
          }
          return true;
        };

        const start = Date.now();
        if (matchesNow()) {
          return { ok: true, matched: true, elapsedMs: 0, tabId: tab.tabId, url: tab.url };
        }
        // Bounded poll for async simulator HTML updates honoring full timeoutMs (50..30_000)
        const deadline = start + timeoutMs;
        while (Date.now() < deadline) {
          await new Promise(r => setTimeout(r, 25));
          if (matchesNow()) {
            return { ok: true, matched: true, elapsedMs: Date.now() - start, tabId: tab.tabId, url: tab.url };
          }
        }
        const err = new Error(`Timed out after ${Date.now() - start}ms waiting for page condition on tab ${tab.tabId}`);
        err.rpcCode = ERROR_CODES.WAIT_TIMEOUT;
        throw err;
      }

      case METHODS.CONTAINERS_LIST:
        return [...this.#containers.values()].filter(c => this.#policy.isContainerAllowed(c.cookieStoreId));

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
        if (!this.#policy.isContainerAllowed(id)) {
          const err = new Error(`Container "${id}" is outside session scope`);
          err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
          throw err;
        }
        const existed = this.#containers.delete(id);
        for (const [k, c] of this.#cookies.entries()) {
          if (c.cookieStoreId === id) this.#cookies.delete(k);
        }
        return { removed: existed, cookieStoreId: id };
      }

      case METHODS.COOKIES_LIST:
      case METHODS.COOKIES_EXPORT_JAR: {
        const norm = normalizeCookieParams(method, params);
        const domain = norm.domain ? String(norm.domain).toLowerCase() : null;
        const storeId = norm.cookieStoreId ? String(norm.cookieStoreId) : null;
        return [...this.#cookies.values()].filter(c =>
          this.#policy.isContainerAllowed(c.cookieStoreId)
          && (storeId === null || c.cookieStoreId === storeId)
          && (domain === null || c.domain.toLowerCase() === domain || c.domain.toLowerCase().endsWith(`.${domain}`)),
        );
      }

      case METHODS.COOKIES_SET: {
        const norm = normalizeCookieParams(method, params);
        const storeId = String(norm.cookieStoreId ?? 'firefox-default');
        if (!this.#policy.isContainerAllowed(storeId)) {
          const err = new Error(`Container "${storeId}" is outside session scope`);
          err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
          throw err;
        }
        if (!this.#containers.has(storeId)) throw new Error(`Unknown container: ${storeId}`);
        const { domain, pathName } = parseDomainAndPath(norm);
        const cookie = {
          name: String(norm.name ?? ''),
          value: String(norm.value ?? ''),
          domain,
          path: pathName,
          httpOnly: Boolean(norm.httpOnly ?? false),
          secure: Boolean(norm.secure ?? true),
          cookieStoreId: storeId,
        };
        if (!cookie.name || !cookie.domain) throw new Error('Cookie name and domain (or url) are required');
        this.#cookies.set(this.#cookieKey(storeId, cookie.domain, cookie.path, cookie.name), cookie);
        return cookie;
      }

      case METHODS.COOKIES_IMPORT_JAR: {
        const norm = normalizeCookieParams(method, params);
        const items = Array.isArray(norm.cookies) ? norm.cookies : [];
        // Pre-validate EVERY effective destination container BEFORE mutating the first cookie
        const prepared = [];
        for (const c of items) {
          const storeId = String(c.cookieStoreId ?? 'firefox-default');
          if (!this.#policy.isContainerAllowed(storeId)) {
            const err = new Error(`Cookie destination container "${storeId}" is outside session scope`);
            err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
            throw err;
          }
          if (!this.#containers.has(storeId)) throw new Error(`Unknown container: ${storeId}`);
          const { domain, pathName } = parseDomainAndPath(c);
          if (!c.name || !domain) continue;
          prepared.push({
            name: String(c.name),
            value: String(c.value ?? ''),
            domain,
            path: pathName,
            httpOnly: Boolean(c.httpOnly ?? false),
            secure: Boolean(c.secure ?? true),
            cookieStoreId: storeId,
          });
        }
        for (const cookie of prepared) {
          this.#cookies.set(this.#cookieKey(cookie.cookieStoreId, cookie.domain, cookie.path, cookie.name), cookie);
        }
        return { importedCount: prepared.length };
      }

      case METHODS.COOKIES_REMOVE: {
        const norm = normalizeCookieParams(method, params);
        const storeId = String(norm.cookieStoreId ?? 'firefox-default');
        if (!this.#policy.isContainerAllowed(storeId)) {
          const err = new Error(`Container "${storeId}" is outside session scope`);
          err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
          throw err;
        }
        const { domain, pathName } = parseDomainAndPath(params);
        const name = String(params.name ?? '');
        const removed = this.#cookies.delete(this.#cookieKey(storeId, domain, pathName, name));
        return { removed, name, domain, cookieStoreId: storeId };
      }

      case METHODS.PREFS_GET: {
        const name = String(params.name ?? '');
        const entry = this.#prefs.get(name);
        return entry
          ? { name, exists: true, ...entry }
          : { name, exists: false, type: 'invalid', value: null, hasUserValue: false, isLocked: false };
      }

      case METHODS.PREFS_LIST: {
        const prefix = String(params.prefix ?? '');
        const limit = clampFiniteInt(params.limit, 200, 1, 2000, 'limit');
        const items = [];
        for (const [k, v] of this.#prefs.entries()) {
          if (!prefix || k.startsWith(prefix)) {
            items.push({ name: k, exists: true, ...v });
            if (items.length >= limit) break;
          }
        }
        return { count: items.length, prefs: items };
      }

      case METHODS.PREFS_SET: {
        const name = String(params.name ?? '');
        if (!name) throw new Error('Preference name is required');
        if (name.startsWith('extensions.agentNative.')) {
          const err = new Error(`Refusing to modify protected control-plane preference "${name}" via RPC`);
          err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
          throw err;
        }
        const previous = this.#prefs.get(name) ?? { type: 'invalid', value: null, hasUserValue: false, isLocked: false };
        if (previous.isLocked) throw new Error(`Preference "${name}" is locked by policy`);
        if (params.value === null) {
          this.#prefs.delete(name);
          return { name, previous, current: { type: 'invalid', value: null, hasUserValue: false, isLocked: false } };
        }
        const type = typeof params.value === 'boolean' ? 'bool' : Number.isInteger(params.value) ? 'int' : 'string';
        const current = { type, value: type === 'string' ? String(params.value) : params.value, hasUserValue: true, isLocked: false };
        this.#prefs.set(name, current);
        return { name, previous, current };
      }

      case METHODS.PREFS_SNAPSHOT: {
        const prefix = String(params.prefix ?? '');
        const limit = clampFiniteInt(params.limit, 200, 1, 2000, 'limit');
        const snapId = `pref-snap-${this.#nextPrefSnapId++}`;
        const items = [];
        const saved = new Map();
        for (const [k, v] of this.#prefs.entries()) {
          if (!prefix || k.startsWith(prefix)) {
            items.push({ name: k, exists: true, ...v });
            saved.set(k, { ...v });
            if (items.length >= limit) break;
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
        let restoredCount = 0;
        const skippedLocked = [];
        for (const [k, v] of saved.entries()) {
          const live = this.#prefs.get(k);
          if (k.startsWith('extensions.agentNative.') || live?.isLocked || v.isLocked) {
            skippedLocked.push(k);
            continue;
          }
          this.#prefs.set(k, { ...v });
          restoredCount++;
        }
        return { restored: true, snapshotId: params.snapshotId, count: restoredCount, skippedLocked };
      }

      case METHODS.ADDONS_LIST:
        return [...this.#addons.values()];

      case METHODS.ADDONS_INSTALL: {
        validateAddonPath(params.filePath, Boolean(params.temporary), this.#policy.getAllowedAddonDirs());
        const id = String(params.id ?? `local-${this.#addons.size + 1}@floorp.local`);
        const addon = {
          id,
          name: String(params.name ?? id),
          version: String(params.version ?? '1.0.0'),
          enabled: true,
          temporary: Boolean(params.temporary ?? false),
          sourcePath: String(params.filePath),
        };
        this.#addons.set(id, addon);
        return addon;
      }

      case METHODS.ADDONS_SET_ENABLED: {
        const id = String(params.addonId ?? '');
        if (id === 'agent-native@floorp.local' && !params.enabled) {
          throw new Error('Refusing to disable active agent-native control add-on via self-RPC');
        }
        const addon = this.#addons.get(id);
        if (!addon) throw new Error(`Add-on not found: ${id}`);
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

      case METHODS.HAR_EXPORT: {
        const res = this.#har.exportHar({ ...params, allowedContainerIds: allowedContainers });
        if (!params.passive) {
          const tid = params.tabId !== undefined ? Number(params.tabId) : null;
          const tabObj = tid !== null && Number.isInteger(tid) ? this.#tabs.get(tid) : null;
          this.#routineEngine.observeAction({
            kind: 'harExport',
            tabId: tabObj ? tabObj.tabId : null,
            cookieStoreId: params.cookieStoreId ?? tabObj?.cookieStoreId ?? 'firefox-default',
            url: tabObj?.url ?? '',
          });
        }
        return res;
      }

      case METHODS.HAR_CLEAR:
        return this.#har.clear({ ...params, allowedContainerIds: allowedContainers });

      case METHODS.HAR_STATS:
        return this.#har.stats();

      case METHODS.AGENT_RUN:
        return this.#agentRunner.runTask(params);

      case METHODS.AGENT_STATUS:
        return this.#agentRunner.getStatus(params.runId);

      case METHODS.AGENT_CANCEL:
        return this.#agentRunner.cancel(params.runId);

      default:
        if (ROUTINE_METHODS.has(method)) {
          return this.#routineEngine.invoke(method, params, allowedContainers);
        }
        throw new Error(`Unsupported method: ${method}`);
    }
  }

  recordExternalHarEntry(entry) {
    return this.#har.record(entry);
  }

  get isRoutinesPersistent() {
    return this.#routinesPersistent;
  }

  getHumanHandoffs() {
    return [...this.#humanHandoffLog];
  }
}
