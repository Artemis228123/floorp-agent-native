/**
 * Scoped capability policy for Floorp Agent-Native sessions.
 * Allows fine-grained grants (e.g. read-only snapshots vs full prefs/addons/cookies)
 * and prevents unauthorized privilege expansion from untrusted web content.
 */

import { METHODS } from './schema.mjs';

export const CAPABILITIES = Object.freeze({
  READ: 'read',
  ACT: 'act',
  TABS: 'tabs',
  CONTAINERS: 'containers',
  COOKIES: 'cookies',
  PREFS: 'prefs',
  ADDONS: 'addons',
  HAR: 'har',
  AGENT: 'agent',
  SYSTEM: 'system',
});

export const ALL_CAPABILITIES = Object.freeze(Object.values(CAPABILITIES));

const METHOD_CAPABILITY = Object.freeze({
  [METHODS.HEALTH]: CAPABILITIES.SYSTEM,
  [METHODS.MEMORY_STATS]: CAPABILITIES.SYSTEM,
  [METHODS.MEMORY_GC_TABS]: CAPABILITIES.SYSTEM,
  [METHODS.TABS_LIST]: CAPABILITIES.TABS,
  [METHODS.TABS_OPEN]: CAPABILITIES.TABS,
  [METHODS.TABS_CLOSE]: CAPABILITIES.TABS,
  [METHODS.TABS_NAVIGATE]: CAPABILITIES.TABS,
  [METHODS.TABS_HANDOFF_HUMAN]: CAPABILITIES.TABS,
  [METHODS.PAGE_READ]: CAPABILITIES.READ,
  [METHODS.PAGE_SNAPSHOT]: CAPABILITIES.READ,
  [METHODS.PAGE_DIFF]: CAPABILITIES.READ,
  [METHODS.PAGE_ACT]: CAPABILITIES.ACT,
  [METHODS.CONTAINERS_LIST]: CAPABILITIES.CONTAINERS,
  [METHODS.CONTAINERS_CREATE]: CAPABILITIES.CONTAINERS,
  [METHODS.CONTAINERS_REMOVE]: CAPABILITIES.CONTAINERS,
  [METHODS.COOKIES_LIST]: CAPABILITIES.COOKIES,
  [METHODS.COOKIES_SET]: CAPABILITIES.COOKIES,
  [METHODS.COOKIES_REMOVE]: CAPABILITIES.COOKIES,
  [METHODS.PREFS_GET]: CAPABILITIES.PREFS,
  [METHODS.PREFS_SET]: CAPABILITIES.PREFS,
  [METHODS.PREFS_SNAPSHOT]: CAPABILITIES.PREFS,
  [METHODS.PREFS_RESTORE]: CAPABILITIES.PREFS,
  [METHODS.ADDONS_LIST]: CAPABILITIES.ADDONS,
  [METHODS.ADDONS_INSTALL]: CAPABILITIES.ADDONS,
  [METHODS.ADDONS_SET_ENABLED]: CAPABILITIES.ADDONS,
  [METHODS.ADDONS_UNINSTALL]: CAPABILITIES.ADDONS,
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

export function createCapabilityPolicy(granted = ALL_CAPABILITIES, options = {}) {
  const allowed = new Set(granted);
  const allowedContainerIds = options.allowedContainerIds ? new Set(options.allowedContainerIds) : null;
  const readOnlyPrefs = Boolean(options.readOnlyPrefs);

  return {
    canInvoke(method, params = {}) {
      const cap = requiredCapabilityFor(method);
      if (!cap || !allowed.has(cap)) {
        return { allowed: false, reason: `Missing capability "${cap ?? 'unknown'}" for ${method}` };
      }
      if (readOnlyPrefs && (method === METHODS.PREFS_SET || method === METHODS.PREFS_RESTORE)) {
        return { allowed: false, reason: 'Session policy enforces read-only preferences' };
      }
      if (allowedContainerIds && typeof params.cookieStoreId === 'string' && !allowedContainerIds.has(params.cookieStoreId)) {
        return { allowed: false, reason: `Container "${params.cookieStoreId}" is outside session scope` };
      }
      return { allowed: true };
    },
    listCapabilities() {
      return [...allowed];
    },
  };
}

/**
 * Redact sensitive header/cookie values for audit logs when requested.
 */
const SENSITIVE_HEADER_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)$/i;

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
