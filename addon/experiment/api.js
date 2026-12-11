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
const { ExtensionCommon } = ChromeUtils.importESModule('resource://gre/modules/ExtensionCommon.sys.mjs');
const { ExtensionError } = ChromeUtils.importESModule('resource://gre/modules/ExtensionUtils.sys.mjs');
const { FileUtils } = ChromeUtils.importESModule('resource://gre/modules/FileUtils.sys.mjs');
const { Subprocess } = ChromeUtils.importESModule('resource://gre/modules/Subprocess.sys.mjs');
const { setTimeout: geckoSetTimeout } = ChromeUtils.importESModule('resource://gre/modules/Timer.sys.mjs');

function wrapExtAsync(fn) {
  return async (...args) => {
    try {
      return await fn(...args);
    } catch (err) {
      if (err instanceof ExtensionError) throw err;
      throw new ExtensionError(err?.message ?? String(err));
    }
  };
}

const ACTOR_NAME = 'AgentNative';
const RESOURCE_HOST = 'floorp-agent-native';
const PROTECTED_PREF_PREFIX = 'extensions.agentNative.';
const ALLOWED_ADDON_DIRS_PREF = 'extensions.agentNative.allowedAddonDirs';
const ALLOWED_UPLOAD_DIRS_PREF = 'extensions.agentNative.allowedUploadDirs';
const DIRECT_HOST_CONFIG_PREF = 'extensions.agentNative.directHostConfig';
const MAX_DIRECT_READ_BYTES = 1024 * 1024;
const MAX_DIRECT_QUEUE_BYTES = 4 * 1024 * 1024;
const MAX_DIRECT_QUEUE_ITEMS = 64;
const MAX_UPLOAD_FILE_BYTES = 10 * 1024 * 1024;
const MAX_UPLOAD_TOTAL_BYTES = 20 * 1024 * 1024;
const MAX_UPLOAD_FILES = 10;

function encodeUtf8Bytes(str) {
  if (typeof TextEncoder === 'function') {
    return new TextEncoder().encode(str);
  }
  // Gecko ExtensionAPI Cu.Sandbox does not always expose global TextEncoder; encode UTF-8 directly
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    let cp = str.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < str.length) {
      const lo = str.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) {
        cp = ((cp - 0xd800) << 10) + (lo - 0xdc00) + 0x10000;
        i++;
      } else {
        cp = 0xfffd;
      }
    } else if (cp >= 0xd800 && cp <= 0xdfff) {
      cp = 0xfffd;
    }
    if (cp <= 0x7f) {
      bytes.push(cp);
    } else if (cp <= 0x7ff) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp <= 0xffff) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

function readPrefTyped(name) {
  if (String(name) === DIRECT_HOST_CONFIG_PREF) {
    return { exists: true, type: 'string', value: '[REDACTED_CONTROL_PLANE_CONFIG]', hasUserValue: true, isLocked: true };
  }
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
  if (String(name).startsWith(PROTECTED_PREF_PREFIX)) {
    throw new Error(`Refusing to modify protected control-plane preference "${name}" via RPC`);
  }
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

function getAllowedDirRootsFromPref(prefName) {
  if (Services.prefs.getPrefType(prefName) !== Services.prefs.PREF_STRING) {
    return [];
  }
  const raw = Services.prefs.getStringPref(prefName, '').trim();
  if (!raw) return [];
  // Prefer JSON array encoding so legitimate directory names containing ';' or trailing spaces are preserved verbatim!
  if (raw.startsWith('[')) {
    try {
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed.filter(s => typeof s === 'string' && s.length > 0 && !s.includes('\0'));
    } catch {
      return [];
    }
  }
  return raw.split(';').map(s => s.trim()).filter(Boolean);
}

function getAllowedAddonRoots() {
  return getAllowedDirRootsFromPref(ALLOWED_ADDON_DIRS_PREF);
}

function getAllowedUploadRoots() {
  return getAllowedDirRootsFromPref(ALLOWED_UPLOAD_DIRS_PREF);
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
  if (!file.exists()) {
    throw new Error(`Add-on path does not exist: ${filePath}`);
  }
  // Check isSymlink() BEFORE normalize() because nsLocalFileUnix.normalize() resolves symlinks!
  if (file.isSymlink()) {
    throw new Error('Add-on filePath must not be a symbolic link');
  }
  file.normalize();
  if (!file.exists()) {
    throw new Error(`Add-on path does not exist: ${filePath}`);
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
    throw new Error(`Add-on install blocked: set string pref "${ALLOWED_ADDON_DIRS_PREF}" to a JSON array or semicolon-separated list of trusted local directories first`);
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
      if (rf.exists() && rf.isSymlink()) return false;
      rf.normalize();
      if (!rf.exists() || !rf.isDirectory()) return false;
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

function validateLocalRegularFile(filePath, label, options = {}) {
  const allowSymlink = options.allowSymlink === true;
  if (typeof filePath !== 'string' || filePath.trim() === '' || filePath.includes('\0')) {
    throw new Error(`${label} must be a non-empty local path without null bytes`);
  }
  const isWin = String(Services.appinfo?.OS ?? '') === 'WINNT';
  if (/^(?:\\\\|\/\/)/.test(filePath)) {
    throw new Error(`${label} must not be a UNC/network/device path`);
  }
  const isAbsoluteLocal = isWin ? /^[A-Za-z]:[\\/]/.test(filePath) : filePath.startsWith('/');
  if (!isAbsoluteLocal) {
    throw new Error(`${label} must be an absolute local path`);
  }
  const segments = isWin ? filePath.split(/[\\/]/) : filePath.split('/');
  if (segments.includes('..')) {
    throw new Error(`${label} must not contain parent-directory traversal ("..")`);
  }
  const file = new FileUtils.File(filePath);
  if (!file.exists()) {
    throw new Error(`${label} must reference an existing regular file`);
  }
  // Check isSymlink() BEFORE normalize() so POSIX symlinks are caught accurately
  if (!allowSymlink && file.isSymlink()) {
    throw new Error(`${label} must not be a symbolic link`);
  }
  file.normalize();
  if (!file.exists() || !file.isFile()) {
    throw new Error(`${label} must reference an existing regular file`);
  }
  return file;
}

function validateUploadFilePath(filePath) {
  const file = validateLocalRegularFile(filePath, 'Upload filePath', { allowSymlink: false });
  const roots = getAllowedUploadRoots();
  if (roots.length === 0) {
    throw new Error(`File upload blocked: set string pref "${ALLOWED_UPLOAD_DIRS_PREF}" (or launch with --allow-upload-dir) to trusted local directories first`);
  }
  const isWin = String(Services.appinfo?.OS ?? '') === 'WINNT';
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
      if (rf.exists() && rf.isSymlink()) return false;
      rf.normalize();
      if (!rf.exists() || !rf.isDirectory()) return false;
      const base = norm(rf.path);
      if (!base) return false;
      if (!isWin && base === '/') return canonicalPath.startsWith('/');
      return canonicalPath === base || canonicalPath.startsWith(`${base}${sep}`);
    } catch {
      return false;
    }
  });
  if (!inAllowedRoot) {
    throw new Error('Upload filePath is outside operator-configured allowedUploadDirs');
  }
  if (file.fileSize > MAX_UPLOAD_FILE_BYTES) {
    throw new Error(`Upload file "${file.leafName}" (${file.fileSize}B) exceeds max file size (${MAX_UPLOAD_FILE_BYTES}B)`);
  }
  return file;
}

function inferMimeTypeForFile(file) {
  try {
    const mimeSvc = Cc['@mozilla.org/mime;1']?.getService(Ci.nsIMIMEService);
    if (mimeSvc) {
      const detected = mimeSvc.getTypeFromFile(file);
      if (detected) return String(detected);
    }
  } catch {}
  const leaf = String(file.leafName ?? '').toLowerCase();
  const ext = leaf.includes('.') ? leaf.split('.').pop() : '';
  const map = {
    txt: 'text/plain',
    csv: 'text/csv',
    json: 'application/json',
    md: 'text/markdown',
    html: 'text/html',
    xml: 'application/xml',
    pdf: 'application/pdf',
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    webp: 'image/webp',
    gif: 'image/gif',
    svg: 'image/svg+xml',
    zip: 'application/zip',
  };
  return map[ext] ?? 'application/octet-stream';
}

async function readBoundedLocalFileBytes(file, maxBytes) {
  if (file.fileSize > maxBytes) {
    throw new Error(`Upload file "${file.leafName}" (${file.fileSize}B) exceeds max file size (${maxBytes}B)`);
  }
  if (typeof globalThis.IOUtils?.read === 'function') {
    const bytes = await globalThis.IOUtils.read(file.path, { maxBytes: maxBytes + 1 });
    if (bytes.byteLength > maxBytes) {
      throw new Error(`Upload file "${file.leafName}" exceeds max file size (${maxBytes}B)`);
    }
    return bytes;
  }
  const fis = Cc['@mozilla.org/network/file-input-stream;1'].createInstance(Ci.nsIFileInputStream);
  const bis = Cc['@mozilla.org/binaryinputstream;1'].createInstance(Ci.nsIBinaryInputStream);
  fis.init(file, 0x01 /* PR_RDONLY */, 0o444, 0);
  bis.setInputStream(fis);
  try {
    const avail = bis.available();
    if (avail > maxBytes) {
      throw new Error(`Upload file "${file.leafName}" (${avail}B) exceeds max file size (${maxBytes}B)`);
    }
    return new Uint8Array(bis.readByteArray(avail));
  } finally {
    try { bis.close(); } catch {}
    try { fis.close(); } catch {}
  }
}

function readDirectHostConfig() {
  if (Services.prefs.getPrefType(DIRECT_HOST_CONFIG_PREF) !== Services.prefs.PREF_STRING) {
    return null;
  }
  const raw = Services.prefs.getStringPref(DIRECT_HOST_CONFIG_PREF, '').trim();
  if (!raw) return null;
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('directHostConfig pref must be a JSON object');
  }
  // Allow package-manager symlinks (e.g. /usr/bin/node -> nodejs or Homebrew) for nodePath, verifying final leafName
  const nodeFile = validateLocalRegularFile(parsed.nodePath, 'directHostConfig.nodePath', { allowSymlink: true });
  if (!/^node(?:js|\d+(?:\.\d+)*)?(?:\.exe)?$/i.test(nodeFile.leafName)) {
    throw new Error('directHostConfig.nodePath must point to a node executable');
  }
  const cliFile = validateLocalRegularFile(parsed.cliPath, 'directHostConfig.cliPath', { allowSymlink: false });
  if (!/cli\.mjs$/i.test(cliFile.leafName)) {
    throw new Error('directHostConfig.cliPath must point to cli.mjs');
  }
  const session = String(parsed.session ?? 'live').trim();
  if (!/^[a-zA-Z0-9._-]{1,64}$/.test(session)) {
    throw new Error('directHostConfig.session must be 1-64 safe identifier characters');
  }
  let routinesFile = null;
  if (typeof parsed.routinesFile === 'string' && parsed.routinesFile.trim()) {
    const rf = parsed.routinesFile.trim();
    const isWin = String(Services.appinfo?.OS ?? '') === 'WINNT';
    const isAbs = isWin ? /^[A-Za-z]:[\\/]/.test(rf) : rf.startsWith('/');
    const segs = isWin ? rf.split(/[\\/]/) : rf.split('/');
    if (rf.includes('\0') || /^(?:\\\\|\/\/)/.test(rf) || !isAbs || segs.includes('..')) {
      throw new Error('directHostConfig.routinesFile must be an absolute local path without traversal');
    }
    routinesFile = rf;
  }
  let allowedUploadDirs = [];
  if (Array.isArray(parsed.allowedUploadDirs)) {
    const isWin = String(Services.appinfo?.OS ?? '') === 'WINNT';
    for (const rawDir of parsed.allowedUploadDirs) {
      if (typeof rawDir !== 'string' || !rawDir.trim() || rawDir.includes('\0')) continue;
      const d = rawDir.trim();
      const isAbs = isWin ? /^[A-Za-z]:[\\/]/.test(d) : d.startsWith('/');
      const segs = isWin ? d.split(/[\\/]/) : d.split('/');
      if (/^(?:\\\\|\/\/)/.test(d) || !isAbs || segs.includes('..')) {
        throw new Error('directHostConfig.allowedUploadDirs entries must be absolute local paths without traversal');
      }
      allowedUploadDirs.push(d);
    }
  }
  const allowPrivileged = parsed.allowPrivileged === true;
  return {
    nodePath: nodeFile.path,
    cliPath: cliFile.path,
    workdir: cliFile.parent?.path ?? undefined,
    session,
    allowPrivileged,
    routinesFile,
    allowedUploadDirs,
  };
}

this.agentNative = class extends ExtensionAPI {
  #actorsRegistered = false;
  #resourceRegistered = false;
  #directProc = null;
  #directConnectSeq = 0;
  #directLaunchCount = 0;
  #directWriteQueue = [];
  #directInflightWrite = null;
  #directQueuedBytes = 0;
  #directWriting = false;
  #directMessageListeners = new Set();
  #directDisconnectListeners = new Set();

  #getResourceHandler() {
    return Services.io.getProtocolHandler('resource').QueryInterface(Ci.nsIResProtocolHandler);
  }

  #closeDirectHost(reason = 'Direct host closed', notify = true) {
    const proc = this.#directProc;
    this.#directProc = null;
    const inflight = this.#directInflightWrite;
    this.#directInflightWrite = null;
    const pendingWrites = this.#directWriteQueue;
    this.#directWriteQueue = [];
    this.#directQueuedBytes = 0;
    this.#directWriting = false;
    if (inflight && !inflight.settled) {
      inflight.settled = true;
      try { inflight.reject(new ExtensionError(reason)); } catch {}
    }
    for (const item of pendingWrites) {
      if (!item.settled) {
        item.settled = true;
        try { item.reject(new ExtensionError(reason)); } catch {}
      }
    }
    if (proc) {
      try { proc.stdin.close().catch(() => {}); } catch {}
      try { proc.kill(1500).catch(() => {}); } catch {}
    }
    if (notify) {
      for (const fn of [...this.#directDisconnectListeners]) {
        try { fn(reason); } catch {}
      }
    }
  }

  #startDirectReadLoop(proc) {
    const readNext = async () => {
      try {
        while (this.#directProc === proc) {
          const len = await proc.stdout.readUint32();
          if (len === 0 || len > MAX_DIRECT_READ_BYTES) {
            throw new Error(`Direct host message length ${len} out of bounds (1..${MAX_DIRECT_READ_BYTES})`);
          }
          const msg = await proc.stdout.readJSON(len);
          if (this.#directProc !== proc) break;
          for (const fn of [...this.#directMessageListeners]) {
            try { fn(msg); } catch {}
          }
        }
      } catch (err) {
        if (this.#directProc === proc) {
          this.#closeDirectHost(err?.message ?? 'Direct host EOF', true);
        }
      }
    };
    readNext();
  }

  #drainDirectWriteQueue(proc) {
    if (this.#directWriting || this.#directProc !== proc || this.#directWriteQueue.length === 0) return;
    this.#directWriting = true;
    const item = this.#directWriteQueue.shift();
    this.#directInflightWrite = item;
    const payloadBuf = item.buf;
    const payloadLen = payloadBuf.byteLength;
    const headerBuf = Uint32Array.of(payloadLen).buffer;
    Promise.all([
      proc.stdin.write(headerBuf),
      proc.stdin.write(payloadBuf),
    ])
      .then(() => {
        // Ignore stale completions from a disconnected/replaced process so new queue accounting is never corrupted!
        if (this.#directProc !== proc || this.#directInflightWrite !== item) return;
        this.#directInflightWrite = null;
        this.#directQueuedBytes = Math.max(0, this.#directQueuedBytes - payloadLen);
        this.#directWriting = false;
        if (!item.settled) {
          item.settled = true;
          item.resolve({ queued: false, writtenBytes: payloadLen });
        }
        this.#drainDirectWriteQueue(proc);
      })
      .catch((err) => {
        if (this.#directProc !== proc || this.#directInflightWrite !== item) return;
        this.#directInflightWrite = null;
        this.#directQueuedBytes = Math.max(0, this.#directQueuedBytes - payloadLen);
        this.#directWriting = false;
        const msg = err?.message ?? 'Direct host write failed';
        if (!item.settled) {
          item.settled = true;
          try { item.reject(new ExtensionError(msg)); } catch {}
        }
        this.#closeDirectHost(msg, true);
      });
  }

  #ensureUnregistered() {
    this.#directConnectSeq++;
    this.#closeDirectHost('Extension shutdown', false);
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

    const api = {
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
                pageshow: { capture: true },
                DOMContentLoaded: {},
              },
            },
            allFrames: false,
            matches: ['http://*/*', 'https://*/*', 'file://*/*'],
            safeForUntrustedWebProcess: true,
          });
          this.#actorsRegistered = true;
          return { ok: true, alreadyRegistered: false };
        },

        unregisterActors: async () => {
          this.#ensureUnregistered();
          return { ok: true };
        },

        queryTabActor: async (tabId, messageName, payload = {}) => {
          const isReadOnlyQuery = messageName === 'AgentNative:Read'
            || messageName === 'AgentNative:Snapshot'
            || messageName === 'AgentNative:RawHtml';
          const runOnce = async () => {
            const nativeTab = getNativeTab(tabId);
            const browser = nativeTab.linkedBrowser;
            const windowGlobal = browser?.browsingContext?.currentWindowGlobal;
            if (!windowGlobal) {
              throw new Error(`Tab ${tabId} has no active WindowGlobal (may be discarded or loading)`);
            }
            const actor = windowGlobal.getActor(ACTOR_NAME);
            return actor.sendQuery(messageName, payload);
          };
          try {
            return await runOnce();
          } catch (err) {
            // Retry idempotent read-only queries ONCE if a live page swapped WindowGlobal mid-flight
            if (isReadOnlyQuery && /destroyed before query|Actor .* destroyed/i.test(String(err?.message ?? ''))) {
              await new Promise(r => geckoSetTimeout(r, 120));
              return await runOnce();
            }
            throw err;
          }
        },

        uploadFilesToTab: async (tabId, ref, files, options = {}) => {
          if (typeof ref !== 'string' || !ref.trim()) {
            throw new Error('page.upload requires a non-empty @eN ref targeting <input type="file">');
          }
          if (!Array.isArray(files) || files.length === 0) {
            throw new Error('page.upload requires a non-empty array of local file paths');
          }
          if (files.length > MAX_UPLOAD_FILES) {
            throw new Error(`page.upload supports at most ${MAX_UPLOAD_FILES} files per call`);
          }
          // Pre-validate EVERY file path and cumulative byte ceiling BEFORE reading any bytes!
          const validated = [];
          let totalBytes = 0;
          for (const filePath of files) {
            const file = validateUploadFilePath(filePath);
            totalBytes += file.fileSize;
            if (totalBytes > MAX_UPLOAD_TOTAL_BYTES) {
              throw new Error(`Total upload size (${totalBytes}B) exceeds ceiling (${MAX_UPLOAD_TOTAL_BYTES}B)`);
            }
            validated.push(file);
          }
          const payloads = [];
          for (const file of validated) {
            const bytes = await readBoundedLocalFileBytes(file, MAX_UPLOAD_FILE_BYTES);
            payloads.push({
              name: String(file.leafName || 'upload.bin'),
              mimeType: inferMimeTypeForFile(file),
              lastModified: Number(file.lastModifiedTime || Date.now()),
              size: bytes.byteLength,
              bytes,
            });
          }
          const nativeTab = getNativeTab(tabId);
          const browser = nativeTab.linkedBrowser;
          const windowGlobal = browser?.browsingContext?.currentWindowGlobal;
          if (!windowGlobal) {
            throw new Error(`Tab ${tabId} has no active WindowGlobal (may be discarded or loading)`);
          }
          const actor = windowGlobal.getActor(ACTOR_NAME);
          return actor.sendQuery('AgentNative:Upload', {
            ref: ref.trim(),
            files: payloads,
            ...(options && typeof options === 'object' ? options : {}),
          });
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
            residentUniqueBytes: mgr ? safeRead(() => mgr.residentUnique) : null,
            heapAllocatedBytes: mgr ? safeRead(() => mgr.heapAllocated) : null,
            jsGcHeapBytes: mgr ? safeRead(() => mgr.jsMainRuntimeGCHeap) : null,
            actorsRegistered: this.#actorsRegistered,
            resourceHost: this.#resourceRegistered ? RESOURCE_HOST : null,
          };
        },

        getBrowserInfo: async () => {
          const nonce = Services.env?.exists('FLOORP_AGENT_LAUNCH_NONCE')
            ? Services.env.get('FLOORP_AGENT_LAUNCH_NONCE')
            : null;
          return {
            name: String(Services.appinfo?.name ?? 'Gecko'),
            version: String(Services.appinfo?.version ?? ''),
            platformVersion: String(Services.appinfo?.platformVersion ?? ''),
            os: String(Services.appinfo?.OS ?? ''),
            launchNonce: nonce || null,
          };
        },

        hasDirectHostConfig: async () => {
          try {
            return Boolean(readDirectHostConfig());
          } catch {
            return false;
          }
        },

        connectDirectHost: async () => {
          const cfg = readDirectHostConfig();
          if (!cfg) {
            throw new Error(`No ${DIRECT_HOST_CONFIG_PREF} configured`);
          }
          const seq = ++this.#directConnectSeq;
          const isInitialHost = this.#directLaunchCount === 0;
          this.#directLaunchCount++;
          this.#closeDirectHost('Reconnecting direct host', false);
          const args = [cfg.cliPath, 'native-host', '--session', cfg.session];
          if (cfg.allowPrivileged) args.push('--allow-privileged');
          if (cfg.routinesFile) args.push('--routines-file', cfg.routinesFile);
          for (const dir of cfg.allowedUploadDirs ?? []) {
            args.push('--allow-upload-dir', dir);
          }
          // Pass FLOORP_AGENT_READY_FILE ONLY to the initial startup host; strip it on reconnects
          // because the launcher deletes readyDir after startup (otherwise replacement hosts would hit ENOENT/EEXIST!)
          const spawnOpts = {
            command: cfg.nodePath,
            arguments: args,
            workdir: cfg.workdir,
            environmentAppend: true,
            stderr: 'pipe',
          };
          if (!isInitialHost) {
            spawnOpts.environment = { FLOORP_AGENT_READY_FILE: '' };
          }
          const proc = await Subprocess.call(spawnOpts);
          // Guard against concurrent connectDirectHost() calls or shutdown racing with Subprocess.call()
          if (seq !== this.#directConnectSeq) {
            try { proc.stdin.close().catch(() => {}); } catch {}
            try { proc.kill(1500).catch(() => {}); } catch {}
            throw new Error('Direct host connection was superseded by a newer connect/shutdown');
          }
          this.#directProc = proc;
          this.#startDirectReadLoop(proc);
          // Drain stderr asynchronously so child stderr pipe can never block
          (async () => {
            try {
              while (true) {
                const chunk = await proc.stderr.readString();
                if (!chunk) break;
              }
            } catch {}
          })();
          return { connected: true, pid: proc.pid ?? null, session: cfg.session };
        },

        postDirectHostMessage: async (message) => {
          const proc = this.#directProc;
          if (!proc) throw new Error('Direct native host is not connected');
          const u8 = encodeUtf8Bytes(JSON.stringify(message));
          const encoded = u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength
            ? u8.buffer
            : u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
          if (encoded.byteLength > MAX_DIRECT_READ_BYTES) {
            throw new Error(`Direct host message (${encoded.byteLength}B) exceeds 1 MiB cap`);
          }
          // Bounded backpressure (counting BOTH waiting items AND active in-flight write against the 64-item / 4 MiB cap!)
          const totalPendingItems = this.#directWriteQueue.length + (this.#directInflightWrite ? 1 : 0);
          if (
            totalPendingItems >= MAX_DIRECT_QUEUE_ITEMS
            || (this.#directQueuedBytes + encoded.byteLength) > MAX_DIRECT_QUEUE_BYTES
          ) {
            this.#closeDirectHost('Direct host write queue ceiling exceeded (stalled host)', true);
            throw new Error(`Direct host write queue exceeded ceiling (${MAX_DIRECT_QUEUE_ITEMS} msgs / ${MAX_DIRECT_QUEUE_BYTES}B)`);
          }
          return new Promise((resolve, reject) => {
            this.#directQueuedBytes += encoded.byteLength;
            this.#directWriteQueue.push({ buf: encoded, resolve, reject, settled: false });
            this.#drainDirectWriteQueue(proc);
          });
        },

        disconnectDirectHost: async () => {
          this.#directConnectSeq++;
          this.#closeDirectHost('Disconnected by add-on', false);
          return { disconnected: true };
        },

        onDirectHostMessage: new ExtensionCommon.EventManager({
          context,
          name: 'agentNative.onDirectHostMessage',
          register: (fire) => {
            const cb = (msg) => fire.async(msg);
            this.#directMessageListeners.add(cb);
            return () => this.#directMessageListeners.delete(cb);
          },
        }).api(),

        onDirectHostDisconnect: new ExtensionCommon.EventManager({
          context,
          name: 'agentNative.onDirectHostDisconnect',
          register: (fire) => {
            const cb = (reason) => fire.async(reason);
            this.#directDisconnectListeners.add(cb);
            return () => this.#directDisconnectListeners.delete(cb);
          },
        }).api(),
    };
    const wrapped = {};
    for (const [k, v] of Object.entries(api)) {
      wrapped[k] = typeof v === 'function' ? wrapExtAsync(v) : v;
    }
    return { agentNative: wrapped };
  }
};
