/* global ExtensionAPI, ChromeUtils, Services, Cc, Ci */
'use strict';

/**
 * Privileged Gecko ExtensionAPI for Floorp / Firefox (ESR 128+).
 * Runs in parent chrome scope — ZERO DevTools, ZERO CDP, strict shutdown cleanup.
 *
 * Capabilities exposed to our privileged system add-on:
 *  - ChromeUtils.registerWindowActor (AgentNativeParent / AgentNativeChild)
 *  - Services.prefs (typed read/write/prefix snapshot)
 *  - AddonManager (install local XPI/directory, enable/disable, uninstall, list)
 *  - Tab focus-free management & explicit human-in-the-loop window surfacing
 *  - Memory telemetry & idle tab discarding
 */

const { AddonManager } = ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs');
const { FileUtils } = ChromeUtils.importESModule('resource://gre/modules/FileUtils.sys.mjs');

const ACTOR_NAME = 'AgentNative';

function readPrefTyped(name) {
  const type = Services.prefs.getPrefType(name);
  if (type === Services.prefs.PREF_INVALID) return { exists: false, type: 'invalid', value: null };
  if (type === Services.prefs.PREF_BOOL) return { exists: true, type: 'bool', value: Services.prefs.getBoolPref(name) };
  if (type === Services.prefs.PREF_INT) return { exists: true, type: 'int', value: Services.prefs.getIntPref(name) };
  return { exists: true, type: 'string', value: Services.prefs.getStringPref(name) };
}

function writePrefTyped(name, value) {
  if (typeof value === 'boolean') {
    Services.prefs.setBoolPref(name, value);
  } else if (typeof value === 'number' && Number.isInteger(value)) {
    Services.prefs.setIntPref(name, value);
  } else if (typeof value === 'string') {
    Services.prefs.setStringPref(name, value);
  } else if (value === null) {
    Services.prefs.clearUserPref(name);
  } else {
    throw new Error(`Unsupported preference value type for "${name}"`);
  }
}

this.agentNative = class extends ExtensionAPI {
  #actorsRegistered = false;

  #ensureUnregistered() {
    if (!this.#actorsRegistered) return;
    try {
      ChromeUtils.unregisterWindowActor(ACTOR_NAME);
    } catch {
      // Already unregistered on shutdown
    }
    this.#actorsRegistered = false;
  }

  onShutdown() {
    // Zero-leak invariant: always unregister window actors on add-on reload or disable.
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
          const parentUrl = extension.rootURI.resolve('actors/AgentNativeParent.sys.mjs');
          const childUrl = extension.rootURI.resolve('actors/AgentNativeChild.sys.mjs');
          ChromeUtils.registerWindowActor(ACTOR_NAME, {
            parent: { esModuleURI: parentUrl },
            child: {
              esModuleURI: childUrl,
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
          const cap = Math.min(Math.max(1, Number(limit) || 200), 2000);
          const names = Services.prefs.getChildList(prefix).slice(0, cap);
          return names.map(name => ({ name, ...readPrefTyped(name) }));
        },

        installAddonFromPath: async (filePath, temporary = false) => {
          const file = new FileUtils.File(filePath);
          if (!file.exists()) {
            throw new Error(`Add-on path does not exist: ${filePath}`);
          }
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
          const addon = await AddonManager.getAddonByID(addonId);
          if (!addon) throw new Error(`Add-on not found: ${addonId}`);
          if (enabled) await addon.enable();
          else await addon.disable();
          return { id: addon.id, isActive: addon.isActive, userDisabled: addon.userDisabled };
        },

        uninstallAddon: async (addonId) => {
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
            win.gBrowser.selectedTab = nativeTab;
            win.focus();
          }
          return { tabId, surfaced: true, reason };
        },

        discardTab: async (tabId) => {
          const nativeTab = getNativeTab(tabId);
          const win = nativeTab.ownerGlobal;
          if (win?.gBrowser && typeof win.gBrowser.discardBrowser === 'function') {
            win.gBrowser.discardBrowser(nativeTab);
            return { tabId, discarded: true };
          }
          return { tabId, discarded: false };
        },

        getMemorySummary: async () => {
          const mgr = Cc['@mozilla.org/memory-reporter-manager;1']?.getService(Ci.nsIMemoryReporterManager);
          return {
            residentFastBytes: mgr ? mgr.residentFast : null,
            explicitBytes: mgr ? mgr.explicit : null,
            jsGcHeapBytes: mgr ? mgr.jsMainRuntimeGCHeap : null,
            actorsRegistered: this.#actorsRegistered,
          };
        },
      },
    };
  }
};
