/**
 * Protocol contracts for Floorp Agent-Native IPC, Native Messaging, and MCP.
 * Pure Node.js v24 ESM (zero external dependencies).
 */

export const PROTOCOL_VERSION = '1.0.0';
export const MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024; // Firefox Native Messaging hard limit (1 MiB)
export const MAX_IPC_LINE_BYTES = 2 * 1024 * 1024;

export const METHODS = Object.freeze({
  // System & Lifecycle
  HEALTH: 'system.health',
  MEMORY_STATS: 'system.memoryStats',
  MEMORY_GC_TABS: 'system.hibernateIdleTabs',

  // Tabs & Navigation (focus-free background execution + human handoff)
  TABS_LIST: 'tabs.list',
  TABS_OPEN: 'tabs.open',
  TABS_CLOSE: 'tabs.close',
  TABS_NAVIGATE: 'tabs.navigate',
  TABS_HANDOFF_HUMAN: 'tabs.handoffHuman',

  // Token-Compact Page Views & Fail-Fast Actions
  PAGE_READ: 'page.read',
  PAGE_SNAPSHOT: 'page.snapshot',
  PAGE_DIFF: 'page.diff',
  PAGE_ACT: 'page.act',

  // Native Firefox/Floorp State (zero DevTools / zero CDP)
  CONTAINERS_LIST: 'containers.list',
  CONTAINERS_CREATE: 'containers.create',
  CONTAINERS_REMOVE: 'containers.remove',
  COOKIES_LIST: 'cookies.list',
  COOKIES_SET: 'cookies.set',
  COOKIES_REMOVE: 'cookies.remove',
  PREFS_GET: 'prefs.get',
  PREFS_SET: 'prefs.set',
  PREFS_SNAPSHOT: 'prefs.snapshot',
  PREFS_RESTORE: 'prefs.restore',
  ADDONS_LIST: 'addons.list',
  ADDONS_INSTALL: 'addons.install',
  ADDONS_SET_ENABLED: 'addons.setEnabled',
  ADDONS_UNINSTALL: 'addons.uninstall',

  // Bounded Zero-DevTools HAR 1.2 Capture
  HAR_CONFIGURE: 'har.configure',
  HAR_EXPORT: 'har.export',
  HAR_CLEAR: 'har.clear',
  HAR_STATS: 'har.stats',

  // Embedded In-Browser Agent Runner
  AGENT_RUN: 'agent.run',
  AGENT_STATUS: 'agent.status',
  AGENT_CANCEL: 'agent.cancel',
});

export const VALID_METHOD_SET = new Set(Object.values(METHODS));

export const ERROR_CODES = Object.freeze({
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  PERMISSION_DENIED: -32001,
  ELEMENT_NOT_ACTIONABLE: -32010,
  ELEMENT_OBSCURED: -32011,
  STALE_REF: -32012,
  HUMAN_GATE_REQUIRED: -32020,
  MEMORY_LIMIT_EXCEEDED: -32030,
  MESSAGE_TOO_LARGE: -32040,
});

export function createRequest(id, method, params = {}) {
  if (typeof method !== 'string' || !VALID_METHOD_SET.has(method)) {
    throw new TypeError(`Unknown protocol method: ${String(method)}`);
  }
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    throw new TypeError('Protocol params must be a plain object');
  }
  return {
    jsonrpc: '2.0',
    id,
    method,
    params,
  };
}

export function createResponse(id, result) {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

export function createErrorResponse(id, code, message, data = undefined) {
  const error = {
    code,
    message: sanitizeControlChars(String(message)),
    ...(data !== undefined ? { data } : {}),
  };
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error,
  };
}

export function validateIncomingRequest(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return { ok: false, code: ERROR_CODES.INVALID_REQUEST, message: 'Message must be a JSON object' };
  }
  if (msg.jsonrpc !== '2.0') {
    return { ok: false, code: ERROR_CODES.INVALID_REQUEST, message: 'Expected jsonrpc: "2.0"' };
  }
  if (typeof msg.method !== 'string' || !VALID_METHOD_SET.has(msg.method)) {
    return { ok: false, code: ERROR_CODES.METHOD_NOT_FOUND, message: `Unsupported method: ${String(msg.method)}` };
  }
  if (msg.params !== undefined && (msg.params === null || typeof msg.params !== 'object' || Array.isArray(msg.params))) {
    return { ok: false, code: ERROR_CODES.INVALID_PARAMS, message: 'params must be a plain object' };
  }
  return {
    ok: true,
    id: msg.id ?? null,
    method: msg.method,
    params: msg.params ?? {},
  };
}

/**
 * Strip raw control characters from untrusted page/diagnostic strings so
 * stderr, logs, and terminal outputs cannot be terminal-injection attacked.
 */
export function sanitizeControlChars(text) {
  return String(text).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}
