/**
 * Protocol contracts for Gecko Agent-Native IPC, Native Messaging, and MCP.
 * Pure Node.js v24 ESM (zero external dependencies).
 */

export const PROTOCOL_VERSION = '1.3.0';
export const MAX_NATIVE_MESSAGE_BYTES = 1024 * 1024; // Firefox Native Messaging hard limit (1 MiB)
export const MAX_NATIVE_REPLY_BYTES = 850 * 1024; // Safe ceiling below 1 MiB for serialized replies/HAR pages
export const MAX_IPC_LINE_BYTES = 2 * 1024 * 1024;
export const MAX_RAW_HTML_BYTES = 128 * 1024; // Hard cap even when caller explicitly requests raw HTML
export const MAX_SCREENSHOT_BYTES = 780 * 1024; // Hard cap below MAX_NATIVE_REPLY_BYTES for base64 image payloads
export const MAX_UPLOAD_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB per uploaded file
export const MAX_UPLOAD_TOTAL_BYTES = 20 * 1024 * 1024; // 20 MiB total per upload call
export const MAX_UPLOAD_FILES = 10;

export const METHODS = Object.freeze({
  // System & Lifecycle
  HEALTH: 'system.health',
  MEMORY_STATS: 'system.memoryStats',
  MEMORY_GC_TABS: 'system.hibernateIdleTabs',

  // Tabs & Focus-Free Background Execution + Human Handoff
  TABS_LIST: 'tabs.list',
  TABS_OPEN: 'tabs.open',
  TABS_OPEN_BG_WINDOW: 'tabs.openBackgroundWindow',
  TABS_CLOSE: 'tabs.close',
  TABS_NAVIGATE: 'tabs.navigate',
  TABS_HANDOFF_HUMAN: 'tabs.handoffHuman',

  // Token-Compact Page Views, Event-Driven Waits, & Fail-Fast Actions
  PAGE_READ: 'page.read',
  PAGE_SNAPSHOT: 'page.snapshot',
  PAGE_PEEK_SNAPSHOT: 'page.peekSnapshot',
  PAGE_DIFF: 'page.diff',
  PAGE_RAW_HTML: 'page.rawHtml',
  PAGE_SCREENSHOT: 'page.screenshot',
  PAGE_ACT: 'page.act',
  PAGE_UPLOAD: 'page.upload',
  PAGE_WAIT_FOR: 'page.waitFor',

  // Native Firefox/Floorp State (zero DevTools / zero CDP)
  CONTAINERS_LIST: 'containers.list',
  CONTAINERS_CREATE: 'containers.create',
  CONTAINERS_REMOVE: 'containers.remove',
  COOKIES_LIST: 'cookies.list',
  COOKIES_SET: 'cookies.set',
  COOKIES_REMOVE: 'cookies.remove',
  COOKIES_EXPORT_JAR: 'cookies.exportJar',
  COOKIES_IMPORT_JAR: 'cookies.importJar',
  PREFS_GET: 'prefs.get',
  PREFS_LIST: 'prefs.list',
  PREFS_SET: 'prefs.set',
  PREFS_SNAPSHOT: 'prefs.snapshot',
  PREFS_RESTORE: 'prefs.restore',
  ADDONS_LIST: 'addons.list',
  ADDONS_INSTALL: 'addons.install',
  ADDONS_SET_ENABLED: 'addons.setEnabled',
  ADDONS_UNINSTALL: 'addons.uninstall',

  // Bounded Zero-DevTools HAR 1.2 Capture (paginated for Native Messaging 1 MiB transport)
  HAR_CONFIGURE: 'har.configure',
  HAR_EXPORT: 'har.export',
  HAR_CLEAR: 'har.clear',
  HAR_STATS: 'har.stats',

  // Embedded In-Browser Agent Runner
  AGENT_RUN: 'agent.run',
  AGENT_STATUS: 'agent.status',
  AGENT_CANCEL: 'agent.cancel',

  // Procedural Routine Compilation, Auto-Pattern Mining, 3-Tier Self-Healing, & Site Memory
  ROUTINES_RECORD_START: 'routines.recordStart',
  ROUTINES_RECORD_STOP: 'routines.recordStop',
  ROUTINES_SUGGEST: 'routines.suggest',
  ROUTINES_LIST: 'routines.list',
  ROUTINES_GET: 'routines.get',
  ROUTINES_SAVE: 'routines.save',
  ROUTINES_DELETE: 'routines.delete',
  ROUTINES_RUN: 'routines.run',
  ROUTINES_RESUME: 'routines.resume',
  ROUTINES_ROLLBACK: 'routines.rollback',
  ROUTINES_SITE_MEMORY: 'routines.siteMemory',
});

export const VALID_METHOD_SET = new Set(Object.values(METHODS));

export const ERROR_CODES = Object.freeze({
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  PERMISSION_DENIED: -32001,
  AUTH_REQUIRED: -32002,
  ELEMENT_NOT_ACTIONABLE: -32010,
  ELEMENT_OBSCURED: -32011,
  STALE_REF: -32012,
  WAIT_TIMEOUT: -32013,
  HUMAN_GATE_REQUIRED: -32020,
  MEMORY_LIMIT_EXCEEDED: -32030,
  MESSAGE_TOO_LARGE: -32040,
  BRIDGE_DISCONNECTED: -32050,
  BRIDGE_TIMEOUT: -32051,
  ROUTINE_STEP_FAILED: -32060,
  ROUTINE_AMBIGUOUS_HEAL: -32061,
  ROUTINE_DESTRUCTIVE_BLOCKED: -32062,
});

/**
 * Strictly validate and clamp finite integer parameters so NaN / Infinity / strings
 * can never bypass memory, node, or timeout ceilings.
 */
export function clampFiniteInt(value, fallback, min, max, paramName = 'parameter') {
  if (value === undefined) return fallback;
  if (typeof value === 'boolean' || value === null || value === '') {
    const err = new TypeError(`Invalid integer for ${paramName}`);
    err.rpcCode = ERROR_CODES.INVALID_PARAMS;
    throw err;
  }
  const n = Number(value);
  if (!Number.isFinite(n)) {
    const err = new TypeError(`Expected finite number for ${paramName}, got ${String(value)}`);
    err.rpcCode = ERROR_CODES.INVALID_PARAMS;
    throw err;
  }
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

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
