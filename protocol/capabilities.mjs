/**
 * Scoped least-privilege capability policy for Gecko Agent-Native sessions.
 * Separates safe daily browsing/reading/HAR observation from high-privilege mutations
 * (Services.prefs writes, AddonManager installs/toggles, cross-container cookie mutations)
 * to minimize prompt-injection blast radius when agents browse untrusted web pages.
 */

import { METHODS } from './schema.mjs';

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
  [METHODS.PAGE_ACT]: CAPABILITIES.ACT,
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
});

export function requiredCapabilityFor(method) {
  return METHOD_CAPABILITY[method] ?? null;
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

  const isContainerAllowed = (storeId) => {
    if (!allowedContainerIds) return true;
    return typeof storeId === 'string' && allowedContainerIds.has(storeId);
  };

  return {
    canInvoke(method, params = {}) {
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
      if (allowedContainerIds) {
        if (typeof params.cookieStoreId === 'string' && !allowedContainerIds.has(params.cookieStoreId)) {
          return { allowed: false, reason: `Container "${params.cookieStoreId}" is outside session scope` };
        }
        // Validate every cookie destination inside cookies.importJar!
        if (method === METHODS.COOKIES_IMPORT_JAR && Array.isArray(params.cookies)) {
          for (const c of params.cookies) {
            const dest = params.cookieStoreId ?? c?.cookieStoreId ?? 'firefox-default';
            if (!allowedContainerIds.has(dest)) {
              return { allowed: false, reason: `Cookie target container "${dest}" is outside session scope` };
            }
          }
        }
        // Opening a tab without an explicit cookieStoreId defaults to firefox-default
        if ((method === METHODS.TABS_OPEN || method === METHODS.TABS_OPEN_BG_WINDOW) && !params.cookieStoreId && !allowedContainerIds.has('firefox-default')) {
          return { allowed: false, reason: 'Container "firefox-default" is outside session scope; specify an allowed cookieStoreId' };
        }
        if ((method === METHODS.COOKIES_SET || method === METHODS.COOKIES_REMOVE) && !params.cookieStoreId && !allowedContainerIds.has('firefox-default')) {
          return { allowed: false, reason: 'Container "firefox-default" is outside session scope; specify an allowed cookieStoreId' };
        }
        if (method === METHODS.HAR_CLEAR && !params.cookieStoreId && params.tabId === undefined) {
          return { allowed: false, reason: 'Unscoped har.clear is disallowed inside a container-scoped session; specify cookieStoreId or tabId' };
        }
      }
      return { allowed: true };
    },
    isContainerAllowed,
    getAllowedContainerIds() {
      return allowedContainerIds ? [...allowedContainerIds] : null;
    },
    getAllowedAddonDirs() {
      return [...allowedAddonDirs];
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
