/* global ExtensionAPI, ChromeUtils, Services, Cc, Ci */
'use strict';

/**
 * Privileged Gecko ExtensionAPI for Floorp & Firefox ESR (128+).
 * Runs in parent chrome scope — ZERO DevTools, ZERO CDP, strict shutdown cleanup.
 *
 * Key real-Gecko invariants:
 *  - Registers a `resource://floorp-agent-native/` substitution so Fission content
 *    processes can load JSWindowActorChild modules even when loaded unpacked via about:debugging.
 *  - Records `hasUserValue` and `isLocked` on preference reads so restore never pins defaults.
 *  - Validates local add-on paths strictly (rejects UNC/SMB, traversal, symlinks, and enforces
 *    operator-configured allowlisted directory roots via `extensions.agentNative.allowedAddonDirs`).
 *  - Avoids synchronous `nsIMemoryReporterManager.explicit` stalls on the main thread.
 */

const { AddonManager } = ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs');
const { FileUtils } = ChromeUtils.importESModule('resource://gre/modules/FileUtils.sys.mjs');

const ACTOR_NAME = 'AgentNative';
const RESOURCE_HOST = 'floorp-agent-native';
const ALLOWED_ADDON_DIRS_PREF = 'extensions.agentNative.allowedAddonDirs';

function readPrefTyped(name) {
  const type = Services.prefs.getPrefType(name);
  const hasUserValue = Services.prefs.prefHasUserValue(name);
  const isLocked = Services.prefs.prefIsLocked(name);
  if (type === Services.prefs.PREF_INVALID) {
    return { exists: false, type: 'invalid', value: null, hasUserValue, isLocked };
  }
  if (type === Services.prefs.PREF_BOOL) {
    return { exists: true, type: 'bool', value: Services.prefs.getBoolPref(name), hasUserValue, isLocked };
  }
  if (type === Services.prefs.PREF_INT) {
    return { exists: true, type: 'int', value: Services.prefs.getIntPref(name), hasUserValue, isLocked };
  }
  return { exists: true, type: 'string', value: Services.prefs.getStringPref(name), hasUserValue, isLocked };
}

function writePrefTyped(name, value) {
  if (Services.prefs.prefIsLocked(name)) {
    throw new Error(`Preference "${name}" is locked by policy`);
  }
  if (value === null) {
    Services.prefs.clearUserPref(name);
    return;
  }
  if (typeof value === 'boolean') {
    Services.prefs.setBoolPref(name, value);
  } else if (typeof value === 'number' && Number.isInteger(value)) {
    Services.prefs.setIntPref(name, value);
  } else if (typeof value === 'string') {
    Services.prefs.setStringPref(name, value);
  } else {
    throw new Error(`Unsupported preference value type for "${name}"`);
  }
}

function getAllowedAddonRoots() {
  if (Services.prefs.getPrefType(ALLOWED_ADDON_DIRS_PREF) !== Services.prefs.PREF_STRING) {
    return [];
  }
  const raw = Services.prefs.getStringPref(ALLOWED_ADDON_DIRS_PREF, '').trim();
  if (!raw) return [];
  return raw.split(';').map(s => s.trim()).filter(Boolean);
}

function validateAddonInstallPath(filePath, temporary) {
  if (typeof filePath !== 'string' || filePath.trim() === '' || filePath.includes('\0')) {
    throw new Error('Add-on filePath must be a non-empty local path without null bytes');
  }
  const isWin = String(Services.appinfo?.OS ?? '') === 'WINNT';
  // Block UNC / SMB / Win32 device namespace paths (`\\server\share`, `//server/share`, `\\?\`, `\\.\`)
  if (/^(?:\\\\|\/\/)/.test(filePath)) {
    throw new Error('Add-on filePath must be a local filesystem path (UNC/network/device paths are forbidden)');
  }
  const isAbsoluteLocal = isWin ? /^[A-Za-z]:[\\/]/.test(filePath) : filePath.startsWith('/');
  if (!isAbsoluteLocal) {
    throw new Error('Add-on filePath must be an absolute local path');
  }
  // Check parent traversal using native OS separator (never treat literal `\` as separator on POSIX!)
  const segments = isWin ? filePath.split(/[\\/]/) : filePath.split('/');
  if (segments.includes('..')) {
    throw new Error('Add-on filePath must not contain parent-directory traversal ("..")');
  }
  if (!temporary && !/\.xpi$/i.test(filePath)) {
    throw new Error('Permanent add-on installation requires a .xpi package path');
  }

  const file = new FileUtils.File(filePath);
  file.normalize();
  if (!file.exists()) {
    throw new Error(`Add-on path does not exist: ${filePath}`);
  }
  if (file.isSymlink()) {
    throw new Error('Add-on filePath must not be a symbolic link');
  }
  if (!temporary && !file.isFile()) {
    throw new Error('Permanent add-on installation requires a regular .xpi file');
  }
  if (temporary && !file.isFile() && !file.isDirectory()) {
    throw new Error('Temporary add-on path must be a regular file or directory');
  }

  // Enforce operator-configured allowlist (deny-by-default unless operator opts in via pref)
  const roots = getAllowedAddonRoots();
  if (roots.length === 0) {
    throw new Error(`Add-on install blocked: set string pref "${ALLOWED_ADDON_DIRS_PREF}" to a semicolon-separated list of trusted local directories first`);
  }
  // Native filesystem containment: preserve literal backslashes and exact case on all non-Windows OSes (including macOS)
  const sep = isWin ? '\\' : '/';
  const norm = (p) => {
    const raw = String(p);
    if (isWin) return raw.replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase();
    return raw === '/' ? '/' : raw.replace(/\/+$/, '');
  };
  const canonicalPath = norm(file.path);
  const inAllowedRoot = roots.some((root) => {
    try {
      const rf = new FileUtils.File(root);
      rf.normalize();
      if (rf.exists() && rf.isSymlink()) return false;
      const base = norm(rf.path);
      if (!base) return false;
      if (!isWin && base === '/') return canonicalPath.startsWith('/');
      return canonicalPath === base || canonicalPath.startsWith(`${base}${sep}`);
    } catch {
      return false;
    }
  });
  if (!inAllowedRoot) {
    throw new Error('Add-on filePath is outside operator-configured allowedAddonDirs');
  }
  return file;
}

this.agentNative = class extends ExtensionAPI {
  #actorsRegistered = false;
  #resourceRegistered = false;

  #getResourceHandler() {
    return Services.io.getProtocolHandler('resource').QueryInterface(Ci.nsIResProtocolHandler);
  }

  #ensureUnregistered() {
    if (this.#actorsRegistered) {
      try {
        ChromeUtils.unregisterWindowActor(ACTOR_NAME);
      } catch {
        // Already unregistered
      }
      this.#actorsRegistered = false;
    }
    if (this.#resourceRegistered) {
      try {
        this.#getResourceHandler().setSubstitution(RESOURCE_HOST, null);
      } catch {
        // Already cleared
      }
      this.#resourceRegistered = false;
    }
  }

  onShutdown() {
    this.#ensureUnregistered();
  }

  getAPI(context) {
    const { extension } = context;
    const { tabManager } = extension;

    const getNativeTab = (tabId) => {
      const tab = tabManager.get(tabId);
      if (!tab || !tab.nativeTab) {
        throw new Error(`Unknown tabId ${tabId}`);
      }
      return tab.nativeTab;
    };

    return {
      agentNative: {
        registerActors: async () => {
          if (this.#actorsRegistered) return { ok: true, alreadyRegistered: true };
          // Register resource:// mapping so Fission content processes can load unpacked actors cleanly
          this.#getResourceHandler().setSubstitution(RESOURCE_HOST, extension.rootURI);
          this.#resourceRegistered = true;
          try {
            ChromeUtils.unregisterWindowActor(ACTOR_NAME);
          } catch {
            // Not previously registered
          }
          ChromeUtils.registerWindowActor(ACTOR_NAME, {
            parent: { esModuleURI: `resource://${RESOURCE_HOST}/actors/AgentNativeParent.sys.mjs` },
            child: {
              esModuleURI: `resource://${RESOURCE_HOST}/actors/AgentNativeChild.sys.mjs`,
              events: {
                pagehide: { capture: true },
                DOMContentLoaded: {},
              },
            },
            allFrames: false,
            matches: ['http://*/*', 'https://*/*', 'file://*/*'],
          });
          this.#actorsRegistered = true;
          return { ok: true, alreadyRegistered: false };
        },

        unregisterActors: async () => {
          this.#ensureUnregistered();
          return { ok: true };
        },

        queryTabActor: async (tabId, messageName, payload = {}) => {
          const nativeTab = getNativeTab(tabId);
          const browser = nativeTab.linkedBrowser;
          const windowGlobal = browser?.browsingContext?.currentWindowGlobal;
          if (!windowGlobal) {
            throw new Error(`Tab ${tabId} has no active WindowGlobal (may be discarded or loading)`);
          }
          const actor = windowGlobal.getActor(ACTOR_NAME);
          return actor.sendQuery(messageName, payload);
        },

        getPref: async (name) => ({ name, ...readPrefTyped(name) }),

        setPref: async (name, value) => {
          const previous = readPrefTyped(name);
          writePrefTyped(name, value);
          return { name, previous, current: readPrefTyped(name) };
        },

        listPrefs: async (prefix = '', limit = 200) => {
          const parsed = Number(limit);
          const cap = Number.isFinite(parsed) ? Math.min(Math.max(1, Math.trunc(parsed)), 2000) : 200;
          const names = Services.prefs.getChildList(prefix).slice(0, cap);
          return names.map(name => ({ name, ...readPrefTyped(name) }));
        },

        installAddonFromPath: async (filePath, temporary = false) => {
          const file = validateAddonInstallPath(filePath, Boolean(temporary));
          if (temporary) {
            const addon = await AddonManager.installTemporaryAddon(file);
            return { id: addon.id, name: addon.name, version: addon.version, temporary: true };
          }
          const install = await AddonManager.getInstallForFile(file);
          await install.install();
          const addon = install.addon;
          return { id: addon?.id ?? null, name: addon?.name ?? null, version: addon?.version ?? null, temporary: false };
        },

        setAddonEnabled: async (addonId, enabled) => {
          if (addonId === extension.id && !enabled) {
            throw new Error('Refusing to disable active agent-native control add-on via self-RPC');
          }
          const addon = await AddonManager.getAddonByID(addonId);
          if (!addon) throw new Error(`Add-on not found: ${addonId}`);
          if (enabled) await addon.enable();
          else await addon.disable();
          return { id: addon.id, isActive: addon.isActive, userDisabled: addon.userDisabled };
        },

        uninstallAddon: async (addonId) => {
          if (addonId === extension.id) {
            throw new Error('Refusing to uninstall active agent-native control add-on via self-RPC');
          }
          const addon = await AddonManager.getAddonByID(addonId);
          if (!addon) throw new Error(`Add-on not found: ${addonId}`);
          await addon.uninstall();
          return { id: addonId, uninstalled: true };
        },

        listAddons: async () => {
          const addons = await AddonManager.getAddonsByTypes(['extension']);
          return addons.map(a => ({
            id: a.id,
            name: a.name,
            version: a.version,
            enabled: !a.userDisabled,
            isActive: a.isActive,
            temporarilyInstalled: Boolean(a.temporarilyInstalled),
          }));
        },

        surfaceTabForHuman: async (tabId, reason = 'Human interaction requested') => {
          const nativeTab = getNativeTab(tabId);
          const win = nativeTab.ownerGlobal;
          if (win?.gBrowser) {
            if (win.windowState === win.STATE_MINIMIZED) {
              win.restore();
            }
            win.gBrowser.selectedTab = nativeTab;
            win.focus();
          }
          return { tabId, surfaced: true, reason };
        },

        discardTab: async (tabId) => {
          const nativeTab = getNativeTab(tabId);
          if (nativeTab.selected) {
            return { tabId, discarded: false, reason: 'Cannot discard currently selected tab' };
          }
          const win = nativeTab.ownerGlobal;
          if (win?.gBrowser && typeof win.gBrowser.discardBrowser === 'function') {
            win.gBrowser.discardBrowser(nativeTab);
            const discarded = !nativeTab.linkedPanel || Boolean(nativeTab.hasAttribute?.('pending'));
            return { tabId, discarded };
          }
          return { tabId, discarded: false };
        },

        getMemorySummary: async () => {
          const mgr = Cc['@mozilla.org/memory-reporter-manager;1']?.getService(Ci.nsIMemoryReporterManager);
          const safeRead = (fn) => {
            try { return fn(); } catch { return null; }
          };
          return {
            residentFastBytes: mgr ? safeRead(() => mgr.residentFast) : null,
            jsGcHeapBytes: mgr ? safeRead(() => mgr.jsMainRuntimeGCHeap) : null,
            actorsRegistered: this.#actorsRegistered,
            resourceHost: this.#resourceRegistered ? RESOURCE_HOST : null,
          };
        },
      },
    };
  }
};
