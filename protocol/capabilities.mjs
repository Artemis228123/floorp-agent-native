/**
 * Scoped least-privilege capability policy for Gecko Agent-Native sessions.
 * Separates safe daily browsing/reading/HAR observation from high-privilege mutations
 * (Services.prefs writes, AddonManager installs/toggles, cross-container cookie mutations)
 * to minimize prompt-injection blast radius when agents browse untrusted web pages.
 *
 * Also normalizes cookie destination stores (`cookieStoreId` vs `storeId` alias) BEFORE
 * authorization so authorization and execution can never disagree on target containers.
 */

import { ERROR_CODES, METHODS } from './schema.mjs';

export const CAPABILITIES = Object.freeze({
  READ: 'read',
  ACT: 'act',
  TABS: 'tabs',
  CONTAINERS: 'containers',
  COOKIES: 'cookies',
  PREFS_READ: 'prefs:read',
  PREFS_WRITE: 'prefs:write',
  ADDONS_READ: 'addons:read',
  ADDONS_WRITE: 'addons:write',
  HAR: 'har',
  AGENT: 'agent',
  ROUTINES: 'routines',
  SYSTEM: 'system',
  // Backwards-compatible aliases
  PREFS: 'prefs',
  ADDONS: 'addons',
});

export const SAFE_DEFAULT_CAPABILITIES = Object.freeze([
  CAPABILITIES.READ,
  CAPABILITIES.ACT,
  CAPABILITIES.TABS,
  CAPABILITIES.CONTAINERS,
  CAPABILITIES.PREFS_READ,
  CAPABILITIES.ADDONS_READ,
  CAPABILITIES.HAR,
  CAPABILITIES.AGENT,
  CAPABILITIES.ROUTINES,
  CAPABILITIES.SYSTEM,
]);

export const ALL_CAPABILITIES = Object.freeze([
  CAPABILITIES.READ,
  CAPABILITIES.ACT,
  CAPABILITIES.TABS,
  CAPABILITIES.CONTAINERS,
  CAPABILITIES.COOKIES,
  CAPABILITIES.PREFS_READ,
  CAPABILITIES.PREFS_WRITE,
  CAPABILITIES.ADDONS_READ,
  CAPABILITIES.ADDONS_WRITE,
  CAPABILITIES.HAR,
  CAPABILITIES.AGENT,
  CAPABILITIES.ROUTINES,
  CAPABILITIES.SYSTEM,
]);

const METHOD_CAPABILITY = Object.freeze({
  [METHODS.HEALTH]: CAPABILITIES.SYSTEM,
  [METHODS.MEMORY_STATS]: CAPABILITIES.SYSTEM,
  [METHODS.MEMORY_GC_TABS]: CAPABILITIES.SYSTEM,
  [METHODS.TABS_LIST]: CAPABILITIES.TABS,
  [METHODS.TABS_OPEN]: CAPABILITIES.TABS,
  [METHODS.TABS_OPEN_BG_WINDOW]: CAPABILITIES.TABS,
  [METHODS.TABS_CLOSE]: CAPABILITIES.TABS,
  [METHODS.TABS_NAVIGATE]: CAPABILITIES.TABS,
  [METHODS.TABS_HANDOFF_HUMAN]: CAPABILITIES.TABS,
  [METHODS.PAGE_READ]: CAPABILITIES.READ,
  [METHODS.PAGE_SNAPSHOT]: CAPABILITIES.READ,
  [METHODS.PAGE_PEEK_SNAPSHOT]: CAPABILITIES.READ,
  [METHODS.PAGE_DIFF]: CAPABILITIES.READ,
  [METHODS.PAGE_RAW_HTML]: CAPABILITIES.READ,
  [METHODS.PAGE_SCREENSHOT]: CAPABILITIES.READ,
  [METHODS.PAGE_ACT]: CAPABILITIES.ACT,
  [METHODS.PAGE_UPLOAD]: CAPABILITIES.ACT,
  [METHODS.PAGE_WAIT_FOR]: CAPABILITIES.READ,
  [METHODS.CONTAINERS_LIST]: CAPABILITIES.CONTAINERS,
  [METHODS.CONTAINERS_CREATE]: CAPABILITIES.CONTAINERS,
  [METHODS.CONTAINERS_REMOVE]: CAPABILITIES.CONTAINERS,
  [METHODS.COOKIES_LIST]: CAPABILITIES.COOKIES,
  [METHODS.COOKIES_SET]: CAPABILITIES.COOKIES,
  [METHODS.COOKIES_REMOVE]: CAPABILITIES.COOKIES,
  [METHODS.COOKIES_EXPORT_JAR]: CAPABILITIES.COOKIES,
  [METHODS.COOKIES_IMPORT_JAR]: CAPABILITIES.COOKIES,
  [METHODS.PREFS_GET]: CAPABILITIES.PREFS_READ,
  [METHODS.PREFS_LIST]: CAPABILITIES.PREFS_READ,
  [METHODS.PREFS_SNAPSHOT]: CAPABILITIES.PREFS_READ,
  [METHODS.PREFS_SET]: CAPABILITIES.PREFS_WRITE,
  [METHODS.PREFS_RESTORE]: CAPABILITIES.PREFS_WRITE,
  [METHODS.ADDONS_LIST]: CAPABILITIES.ADDONS_READ,
  [METHODS.ADDONS_INSTALL]: CAPABILITIES.ADDONS_WRITE,
  [METHODS.ADDONS_SET_ENABLED]: CAPABILITIES.ADDONS_WRITE,
  [METHODS.ADDONS_UNINSTALL]: CAPABILITIES.ADDONS_WRITE,
  [METHODS.HAR_CONFIGURE]: CAPABILITIES.HAR,
  [METHODS.HAR_EXPORT]: CAPABILITIES.HAR,
  [METHODS.HAR_CLEAR]: CAPABILITIES.HAR,
  [METHODS.HAR_STATS]: CAPABILITIES.HAR,
  [METHODS.AGENT_RUN]: CAPABILITIES.AGENT,
  [METHODS.AGENT_STATUS]: CAPABILITIES.AGENT,
  [METHODS.AGENT_CANCEL]: CAPABILITIES.AGENT,
  [METHODS.ROUTINES_RECORD_START]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_RECORD_STOP]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_SUGGEST]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_LIST]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_GET]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_SAVE]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_DELETE]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_RUN]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_RESUME]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_ROLLBACK]: CAPABILITIES.ROUTINES,
  [METHODS.ROUTINES_SITE_MEMORY]: CAPABILITIES.ROUTINES,
});

export function requiredCapabilityFor(method) {
  return METHOD_CAPABILITY[method] ?? null;
}

function resolveStoreAlias(obj) {
  const hasC = obj?.cookieStoreId !== undefined && obj.cookieStoreId !== null && obj.cookieStoreId !== '';
  const hasS = obj?.storeId !== undefined && obj.storeId !== null && obj.storeId !== '';
  if (hasC && hasS && String(obj.cookieStoreId) !== String(obj.storeId)) {
    const err = new TypeError(`Conflicting container identifiers: cookieStoreId="${obj.cookieStoreId}" vs storeId="${obj.storeId}"`);
    err.rpcCode = ERROR_CODES.INVALID_PARAMS;
    throw err;
  }
  if (hasC) return String(obj.cookieStoreId);
  if (hasS) return String(obj.storeId);
  return undefined;
}

/**
 * Canonicalize cookie method params so `storeId` alias is resolved once into `cookieStoreId`
 * before authorization AND before execution (eliminating TOCTOU/alias confusion).
 */
export function normalizeCookieParams(method, params = {}) {
  if (!params || typeof params !== 'object') return params;
  if (
    method !== METHODS.COOKIES_LIST
    && method !== METHODS.COOKIES_EXPORT_JAR
    && method !== METHODS.COOKIES_SET
    && method !== METHODS.COOKIES_REMOVE
    && method !== METHODS.COOKIES_IMPORT_JAR
  ) {
    return params;
  }

  const topStore = resolveStoreAlias(params);
  const { storeId: _droppedAlias, ...rest } = params;

  if (method === METHODS.COOKIES_LIST || method === METHODS.COOKIES_EXPORT_JAR) {
    return topStore !== undefined ? { ...rest, cookieStoreId: topStore } : rest;
  }

  if (method === METHODS.COOKIES_SET || method === METHODS.COOKIES_REMOVE) {
    return { ...rest, cookieStoreId: topStore ?? 'firefox-default' };
  }

  // COOKIES_IMPORT_JAR: normalize every item's effective destination container
  const rawCookies = Array.isArray(params.cookies) ? params.cookies : [];
  const normalizedCookies = rawCookies.map((item) => {
    const itemStore = resolveStoreAlias(item);
    const { storeId: _itemAlias, ...itemRest } = item ?? {};
    const effective = topStore ?? itemStore ?? 'firefox-default';
    return { ...itemRest, cookieStoreId: effective };
  });
  return {
    ...rest,
    ...(topStore !== undefined ? { cookieStoreId: topStore } : {}),
    cookies: normalizedCookies,
  };
}

/**
 * Filesystem-aware canonical containment check for add-on install paths.
 * Uses native OS path semantics:
 *  - On Windows (`win32`): compares normalized backslash paths case-insensitively.
 *  - On POSIX (`linux`, `darwin`, etc.): preserves literal backslashes in filenames and
 *    always enforces exact case sensitivity (never folds case on Darwin volumes).
 */
export function isPathWithinRoots(canonicalFilePath, canonicalRoots, platform = process.platform) {
  const isWin = platform === 'win32';
  const norm = (p) => {
    const raw = String(p);
    if (isWin) {
      const cleaned = raw.replace(/\//g, '\\').replace(/\\+$/, '');
      return cleaned.toLowerCase();
    }
    if (raw === '/') return '/';
    return raw.replace(/\/+$/, '');
  };
  const sep = isWin ? '\\' : '/';
  const target = norm(canonicalFilePath);
  return canonicalRoots.some((root) => {
    const base = norm(root);
    if (!base) return false;
    if (!isWin && base === '/') return target.startsWith('/');
    return target === base || target.startsWith(`${base}${sep}`);
  });
}

export function createCapabilityPolicy(granted = SAFE_DEFAULT_CAPABILITIES, options = {}) {
  const allowed = new Set();
  for (const cap of granted) {
    if (cap === CAPABILITIES.PREFS) {
      allowed.add(CAPABILITIES.PREFS_READ);
      allowed.add(CAPABILITIES.PREFS_WRITE);
    } else if (cap === CAPABILITIES.ADDONS) {
      allowed.add(CAPABILITIES.ADDONS_READ);
      allowed.add(CAPABILITIES.ADDONS_WRITE);
    } else {
      allowed.add(cap);
    }
  }
  const allowedContainerIds = options.allowedContainerIds ? new Set(options.allowedContainerIds) : null;
  const readOnlyPrefs = Boolean(options.readOnlyPrefs);
  const allowRawHtml = options.allowRawHtml ?? true;
  const allowedAddonDirs = Array.isArray(options.allowedAddonDirs) ? [...options.allowedAddonDirs] : [];
  const allowedUploadDirs = Array.isArray(options.allowedUploadDirs) ? [...options.allowedUploadDirs] : [];

  const isContainerAllowed = (storeId) => {
    if (!allowedContainerIds) return true;
    return typeof storeId === 'string' && allowedContainerIds.has(storeId);
  };

  return {
    canInvoke(method, rawParams = {}) {
      const cap = requiredCapabilityFor(method);
      if (!cap || !allowed.has(cap)) {
        return { allowed: false, reason: `Missing capability "${cap ?? 'unknown'}" for ${method}` };
      }
      if (!allowRawHtml && method === METHODS.PAGE_RAW_HTML) {
        return { allowed: false, reason: 'Session policy disables raw HTML extraction to enforce token efficiency' };
      }
      if (readOnlyPrefs && (method === METHODS.PREFS_SET || method === METHODS.PREFS_RESTORE)) {
        return { allowed: false, reason: 'Session policy enforces read-only preferences' };
      }

      let params;
      try {
        params = normalizeCookieParams(method, rawParams);
      } catch (err) {
        return { allowed: false, code: ERROR_CODES.INVALID_PARAMS, reason: err instanceof Error ? err.message : String(err) };
      }

      if (allowedContainerIds) {
        if (typeof params.cookieStoreId === 'string' && !allowedContainerIds.has(params.cookieStoreId)) {
          return { allowed: false, reason: `Container "${params.cookieStoreId}" is outside session scope` };
        }
        if (method === METHODS.COOKIES_IMPORT_JAR && Array.isArray(params.cookies)) {
          for (const c of params.cookies) {
            const dest = c?.cookieStoreId ?? 'firefox-default';
            if (!allowedContainerIds.has(dest)) {
              return { allowed: false, reason: `Cookie target container "${dest}" is outside session scope` };
            }
          }
        }
        if ((method === METHODS.TABS_OPEN || method === METHODS.TABS_OPEN_BG_WINDOW) && !params.cookieStoreId && !allowedContainerIds.has('firefox-default')) {
          return { allowed: false, reason: 'Container "firefox-default" is outside session scope; specify an allowed cookieStoreId' };
        }
        if ((method === METHODS.COOKIES_SET || method === METHODS.COOKIES_REMOVE) && !allowedContainerIds.has(params.cookieStoreId ?? 'firefox-default')) {
          return { allowed: false, reason: `Container "${params.cookieStoreId ?? 'firefox-default'}" is outside session scope` };
        }
        if (method === METHODS.HAR_CLEAR && !params.cookieStoreId && params.tabId === undefined) {
          return { allowed: false, reason: 'Unscoped har.clear is disallowed inside a container-scoped session; specify cookieStoreId or tabId' };
        }
      }
      return { allowed: true, normalizedParams: params };
    },
    isContainerAllowed,
    getAllowedContainerIds() {
      return allowedContainerIds ? [...allowedContainerIds] : null;
    },
    getAllowedAddonDirs() {
      return [...allowedAddonDirs];
    },
    getAllowedUploadDirs() {
      return [...allowedUploadDirs];
    },
    listCapabilities() {
      return [...allowed];
    },
  };
}

/**
 * Redact sensitive header/cookie values for audit logs when requested.
 */
const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)$/i;

export function scrubHeadersForAudit(headers) {
  if (!Array.isArray(headers)) return [];
  return headers.map(h => {
    const name = String(h?.name ?? '');
    const value = String(h?.value ?? '');
    if (SENSITIVE_HEADER_RE.test(name)) {
      return { name, value: `[REDACTED:${value.length}B]` };
    }
    return { name, value };
  });
}
