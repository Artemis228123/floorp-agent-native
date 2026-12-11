/**
 * Zero-Dependency Isolated Gecko Browser Launcher (Floorp & Firefox ESR / Dev / Nightly).
 *
 * Security & Lifecycle Guarantees:
 *  - Pure Node.js v24 Store-mode ZIP/XPI packager with traversal, backslash, and duplicate-entry rejection
 *  - Auto-discovers Floorp, Firefox Unbranded ESR, Firefox Developer Edition, or Nightly
 *  - Refuses primary browser profile roots even through missing descendants under ancestor symlinks/junctions
 *  - Writes `user.js` and `.xpi` atomically without following symlinks (`O_CREAT|O_EXCL|O_NOFOLLOW` + `lstatSync`)
 *  - Serializes `extensions.agentNative.allowedAddonDirs` as a JSON array (immune to ';' in directory paths)
 *  - Never transmits `authToken` until an occupied-endpoint precheck passes AND our own spawned `native-host`
 *    writes an owner-private `O_CREAT|O_EXCL` `0o600` readiness handshake bound to a per-launch `launchNonce`
 *  - Verifies `system.health` echoes the exact `launchNonce` before returning success
 *  - Memoized idempotent `close()` terminates the entire process tree (`taskkill /T /F` on Windows; owned
 *    process group `-pid` `SIGTERM` -> `SIGKILL` awaiting termination on POSIX) and cleans ephemeral dirs on every path
 */

import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  accessSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { METHODS } from '../protocol/schema.mjs';
import { defaultIpcEndpoint, probeEndpointOccupied, sendIpcRequest, validateAuthToken } from './ipc-server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(__dirname, '..');

// Precompute IEEE 802.3 CRC-32 table for pure-JS ZIP/XPI generation
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function validateAndNormalizeZipEntryName(rawName, fromFilesystem = false) {
  const str = String(rawName ?? '');
  if (!str || str.includes('\0')) {
    throw new Error(`Invalid ZIP entry name: "${str}"`);
  }
  if (typeof str.isWellFormed === 'function' && !str.isWellFormed()) {
    throw new Error('ZIP entry name contains ill-formed Unicode (unpaired UTF-16 surrogate)');
  }
  if (!fromFilesystem && str.includes('\\')) {
    throw new Error(`ZIP entry name must use forward slashes (backslashes forbidden): "${str}"`);
  }
  if (fromFilesystem && process.platform !== 'win32' && str.includes('\\')) {
    throw new Error(`Refusing to package Unix filename containing literal backslash into XPI: "${str}"`);
  }
  const normalized = fromFilesystem && process.platform === 'win32' ? str.replace(/\\/g, '/') : str;
  if (normalized.startsWith('/') || /^[A-Za-z]:/.test(normalized) || normalized.endsWith('/')) {
    throw new Error(`ZIP entry name must be a relative file path: "${str}"`);
  }
  const segs = normalized.split('/');
  if (segs.some(s => !s || s === '.' || s === '..')) {
    throw new Error(`ZIP entry name contains empty or traversal segment: "${str}"`);
  }
  return normalized;
}

function collectFilesRecursive(rootDir, curDir = rootDir, out = []) {
  for (const entry of readdirSync(curDir, { withFileTypes: true })) {
    if (process.platform !== 'win32' && entry.name.includes('\\')) {
      throw new Error(`Refusing to package Unix filename containing literal backslash: "${entry.name}"`);
    }
    const full = path.join(curDir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursive(rootDir, full, out);
    } else if (entry.isFile()) {
      const rel = validateAndNormalizeZipEntryName(path.relative(rootDir, full), true);
      out.push({ full, rel });
    }
  }
  return out;
}

/**
 * Build a valid Store-mode ZIP (.xpi) Buffer from an array of `{ rel, data }` entries
 * or a source directory path (zero external dependencies).
 */
export function buildXpiBuffer(sourceDirOrEntries) {
  const entries = typeof sourceDirOrEntries === 'string'
    ? collectFilesRecursive(sourceDirOrEntries).map(({ full, rel }) => ({ rel, data: readFileSync(full) }))
    : sourceDirOrEntries.map(({ rel, data }) => ({
        rel: validateAndNormalizeZipEntryName(rel, false),
        data: Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8'),
      }));

  const seenUtf8Hex = new Set();
  for (const { rel } of entries) {
    const key = Buffer.from(rel, 'utf8').toString('hex');
    if (seenUtf8Hex.has(key)) {
      throw new Error(`Duplicate ZIP entry name in XPI archive: "${rel}"`);
    }
    seenUtf8Hex.add(key);
  }

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { rel, data } of entries) {
    const nameBuf = Buffer.from(rel, 'utf8');
    const sum = crc32(data);
    const size = data.length;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); // Local file header signature
    lfh.writeUInt16LE(20, 4);         // Version needed (2.0)
    lfh.writeUInt16LE(0x0800, 6);     // UTF-8 filename flag
    lfh.writeUInt16LE(0, 8);          // Compression method: 0 (STORE)
    lfh.writeUInt16LE(0, 10);         // Mod time
    lfh.writeUInt16LE(0, 12);         // Mod date
    lfh.writeUInt32LE(sum, 14);       // CRC-32
    lfh.writeUInt32LE(size, 18);      // Compressed size
    lfh.writeUInt32LE(size, 22);      // Uncompressed size
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);         // Extra length
    localParts.push(lfh, nameBuf, data);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0); // Central directory signature
    cdh.writeUInt16LE(20, 4);         // Version made by
    cdh.writeUInt16LE(20, 6);         // Version needed
    cdh.writeUInt16LE(0x0800, 8);     // UTF-8 filename flag
    cdh.writeUInt16LE(0, 10);         // Compression method: STORE
    cdh.writeUInt16LE(0, 12);         // Mod time
    cdh.writeUInt16LE(0, 14);         // Mod date
    cdh.writeUInt32LE(sum, 16);       // CRC-32
    cdh.writeUInt32LE(size, 20);      // Compressed size
    cdh.writeUInt32LE(size, 24);      // Uncompressed size
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);         // Extra length
    cdh.writeUInt16LE(0, 32);         // Comment length
    cdh.writeUInt16LE(0, 34);         // Disk start
    cdh.writeUInt16LE(0, 36);         // Internal attrs
    cdh.writeUInt32LE(0, 38);         // External attrs
    cdh.writeUInt32LE(offset, 42);    // Local header offset
    centralParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + data.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);           // EOCD signature
  eocd.writeUInt16LE(0, 4);                    // Disk number
  eocd.writeUInt16LE(0, 6);                    // Start disk
  eocd.writeUInt16LE(entries.length, 8);       // Entries on disk
  eocd.writeUInt16LE(entries.length, 10);      // Total entries
  eocd.writeUInt32LE(centralBuf.length, 12);   // Central directory size
  eocd.writeUInt32LE(offset, 16);              // Central directory offset
  eocd.writeUInt16LE(0, 20);                   // Comment length

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function discoverGeckoBinaries() {
  const candidates = [];
  if (process.platform === 'win32') {
    const local = process.env.LOCALAPPDATA ?? '';
    candidates.push(
      { browser: 'floorp', path: 'C:\\Program Files\\Ablaze Floorp\\floorp.exe' },
      { browser: 'floorp', path: 'C:\\Program Files (x86)\\Ablaze Floorp\\floorp.exe' },
      ...(local ? [
        { browser: 'floorp', path: path.join(local, 'Ablaze Floorp', 'floorp.exe') },
        { browser: 'floorp', path: path.join(local, 'Programs', 'Floorp', 'floorp.exe') },
      ] : []),
      { browser: 'firefox-dev', path: 'C:\\Program Files\\Firefox Developer Edition\\firefox.exe' },
      { browser: 'firefox-nightly', path: 'C:\\Program Files\\Firefox Nightly\\firefox.exe' },
      { browser: 'firefox', path: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe' },
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      { browser: 'floorp', path: '/Applications/Floorp.app/Contents/MacOS/floorp' },
      { browser: 'firefox-dev', path: '/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox' },
      { browser: 'firefox-nightly', path: '/Applications/Firefox Nightly.app/Contents/MacOS/firefox' },
      { browser: 'firefox', path: '/Applications/Firefox.app/Contents/MacOS/firefox' },
    );
  } else {
    candidates.push(
      { browser: 'floorp', path: '/usr/bin/floorp' },
      { browser: 'floorp', path: '/usr/local/bin/floorp' },
      { browser: 'firefox-esr', path: '/usr/bin/firefox-esr' },
      { browser: 'firefox-dev', path: '/usr/bin/firefox-developer-edition' },
      { browser: 'firefox-nightly', path: '/usr/bin/firefox-nightly' },
      { browser: 'firefox', path: '/usr/bin/firefox' },
    );
  }

  return candidates.filter((c) => {
    try {
      return existsSync(c.path) && statSync(c.path).isFile();
    } catch {
      return false;
    }
  });
}

/**
 * Resolve `targetPath` by walking up to the nearest existing ancestor, resolving that ancestor
 * through `realpathSync` (failing closed on resolution errors), and re-appending missing segments.
 */
function resolvePathWithNearestAncestor(targetPath) {
  const abs = path.resolve(String(targetPath));
  const missing = [];
  let cur = abs;
  while (true) {
    try {
      lstatSync(cur);
      const realBase = realpathSync(cur);
      return missing.length > 0 ? path.join(realBase, ...missing.reverse()) : realBase;
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        throw new Error(`Failed to verify canonical profile path "${targetPath}": ${err.message}`);
      }
      const parent = path.dirname(cur);
      if (parent === cur) {
        throw new Error(`Unable to find an existing ancestor for profile path "${targetPath}"`);
      }
      missing.push(path.basename(cur));
      cur = parent;
    }
  }
}

export function assertNotPrimaryProfileDir(profileDir) {
  const lexical = path.resolve(String(profileDir));
  const canonical = resolvePathWithNearestAncestor(lexical);
  const candidates = [
    process.platform === 'win32' ? lexical.toLowerCase() : lexical,
    process.platform === 'win32' ? canonical.toLowerCase() : canonical,
  ];
  const protectedRoots = [];
  if (process.platform === 'win32' && process.env.APPDATA) {
    protectedRoots.push(
      path.join(process.env.APPDATA, 'Floorp', 'Profiles'),
      path.join(process.env.APPDATA, 'Mozilla', 'Firefox', 'Profiles'),
    );
  }
  const home = homedir();
  protectedRoots.push(
    path.join(home, '.mozilla', 'firefox'),
    path.join(home, '.floorp'),
    path.join(home, 'Library', 'Application Support', 'Firefox', 'Profiles'),
    path.join(home, 'Library', 'Application Support', 'Floorp', 'Profiles'),
  );
  for (const root of protectedRoots) {
    const rootLex = path.resolve(root);
    const rootVariants = [rootLex];
    if (existsSync(rootLex)) {
      try {
        rootVariants.push(realpathSync(rootLex));
      } catch {
        // Keep lexical variant
      }
    }
    for (const rv of rootVariants) {
      const base = process.platform === 'win32' ? rv.toLowerCase() : rv;
      for (const norm of candidates) {
        if (norm === base || norm.startsWith(`${base}${path.sep}`)) {
          throw new Error(`Refusing to launch directly inside primary browser profile root "${root}"; pass an isolated directory instead`);
        }
      }
    }
  }
}

function ensureRealDirectoryNoSymlink(dirPath, label) {
  let exists = false;
  try {
    const st = lstatSync(dirPath);
    exists = true;
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`${label} must be a real directory (symlinks and files are forbidden): ${dirPath}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  if (!exists) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    const st = lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`${label} could not be verified as a real directory: ${dirPath}`);
    }
  }
}

function writeFileNoFollowAtomic(dirPath, filename, content, mode = 0o600) {
  ensureRealDirectoryNoSymlink(dirPath, 'Target directory');
  const dest = path.join(dirPath, filename);
  try {
    const st = lstatSync(dest);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`Refusing to overwrite symlink or non-regular file: ${dest}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  const tmpName = `.${filename}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`;
  const tmpPath = path.join(dirPath, tmpName);
  const openFlags = fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  let fd = null;
  try {
    fd = openSync(tmpPath, openFlags, mode);
    let written = 0;
    while (written < buf.length) {
      written += writeSync(fd, buf, written, buf.length - written);
    }
    closeSync(fd);
    fd = null;
    // Re-check destination immediately prior to atomic replace
    try {
      const stAfter = lstatSync(dest);
      if (stAfter.isSymbolicLink() || !stAfter.isFile()) {
        throw new Error(`Refusing to replace symlink or non-regular file: ${dest}`);
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    renameSync(tmpPath, dest);
  } catch (err) {
    if (fd !== null) {
      try { closeSync(fd); } catch {}
    }
    try { rmSync(tmpPath, { force: true }); } catch {}
    throw err;
  }
}

function validateAllowedDirsOption(dirs, label = 'allowedAddonDirs') {
  if (!Array.isArray(dirs)) return [];
  const out = [];
  for (const raw of dirs) {
    if (typeof raw !== 'string' || !raw.trim() || raw.includes('\0')) {
      throw new Error(`Each ${label} entry must be a non-empty local path without null bytes`);
    }
    if (/^(?:\\\\|\/\/)/.test(raw)) {
      throw new Error(`${label} must not contain UNC/network/device paths`);
    }
    const segs = process.platform === 'win32' ? raw.split(/[\\/]/) : raw.split('/');
    if (segs.includes('..')) {
      throw new Error(`${label} entries must not contain parent-directory traversal ("..")`);
    }
    out.push(path.resolve(raw));
  }
  return out;
}

export async function terminateProcessGroupPosix(pgid, options = {}) {
  const killFn = options.killFn ?? ((pid, sig) => process.kill(pid, sig));
  const termGraceMs = Number(options.termGraceMs ?? 3000);
  const killGraceMs = Number(options.killGraceMs ?? 2000);
  const pollIntervalMs = Number(options.pollIntervalMs ?? 50);

  const probeGroup = () => {
    try {
      killFn(-pgid, 0);
      return 'alive';
    } catch (err) {
      if (err?.code === 'ESRCH') return 'dead';
      if (err?.code === 'EPERM') return 'alive';
      throw new Error(`Unexpected error probing POSIX process group -${pgid}: ${err?.message ?? String(err)}`);
    }
  };

  const waitUntilDead = async (maxMs) => {
    const until = Date.now() + maxMs;
    while (true) {
      if (probeGroup() === 'dead') return true;
      if (Date.now() >= until) return false;
      await new Promise(r => setTimeout(r, pollIntervalMs));
    }
  };

  try {
    killFn(-pgid, 'SIGTERM');
  } catch (err) {
    if (err?.code !== 'ESRCH') {
      throw new Error(`Failed sending SIGTERM to POSIX process group -${pgid}: ${err?.message ?? String(err)}`);
    }
    return { terminated: true, escalated: false };
  }

  if (await waitUntilDead(termGraceMs)) {
    return { terminated: true, escalated: false };
  }

  try {
    killFn(-pgid, 'SIGKILL');
  } catch (err) {
    if (err?.code === 'ESRCH') {
      return { terminated: true, escalated: true };
    }
    throw new Error(`Failed sending SIGKILL to POSIX process group -${pgid}: ${err?.message ?? String(err)}`);
  }

  if (await waitUntilDead(killGraceMs)) {
    return { terminated: true, escalated: true };
  }

  const profileHint = options.profileDir ? ` ("${options.profileDir}")` : '';
  throw new Error(
    `POSIX process group -${pgid} remained alive after SIGKILL (${killGraceMs}ms wait expired); preserving profile directory${profileHint} for safety`,
  );
}

export async function cleanupLauncherResources(state) {
  const {
    proc,
    procExited,
    exitWaitPromise,
    profileDir,
    ephemeralProfile,
    keepProfile,
    readyDir,
    platform = process.platform,
    terminatePosixFn = terminateProcessGroupPosix,
  } = state;

  if (proc && proc.pid) {
    if (platform === 'win32') {
      if (!procExited && proc.exitCode === null) {
        try {
          execFileSync('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { stdio: 'ignore' });
        } catch {
          try { proc.kill('SIGKILL'); } catch {}
        }
      }
      await Promise.race([exitWaitPromise, new Promise(r => setTimeout(r, 2500))]);
    } else {
      // Gate profile directory deletion strictly on confirmed ESRCH process-group termination!
      await terminatePosixFn(proc.pid, { profileDir });
      await Promise.race([exitWaitPromise, new Promise(r => setTimeout(r, 500))]);
    }
  }
  if (readyDir) {
    try { rmSync(readyDir, { recursive: true, force: true }); } catch {}
  }
  if (profileDir && ephemeralProfile && keepProfile !== true) {
    await new Promise(r => setTimeout(r, 250));
    try { rmSync(profileDir, { recursive: true, force: true }); } catch {}
  }
}

export async function launchGeckoBrowser(options = {}) {
  const repoRoot = path.resolve(options.repoRoot ?? DEFAULT_REPO_ROOT);
  const addonDir = path.join(repoRoot, 'addon');
  const cliPath = path.join(repoRoot, 'bin', 'cli.mjs');

  let binaryPath = options.binaryPath ? path.resolve(String(options.binaryPath)) : null;
  if (!binaryPath) {
    const discovered = discoverGeckoBinaries();
    const prefBrowser = options.browser ? String(options.browser).toLowerCase() : null;
    const match = prefBrowser
      ? discovered.find(d => d.browser === prefBrowser || d.browser.startsWith(prefBrowser))
      : discovered[0];
    if (!match) {
      throw new Error(prefBrowser
        ? `Requested Gecko browser "${prefBrowser}" not found; pass --binary <path>`
        : 'No installed Floorp or Firefox binary found; pass --binary <path>');
    }
    binaryPath = match.path;
  }
  let binStat;
  try {
    binStat = statSync(binaryPath);
  } catch {
    throw new Error(`Gecko binary not found: ${binaryPath}`);
  }
  if (!binStat.isFile()) {
    throw new Error(`Gecko binary path is not a regular file: ${binaryPath}`);
  }
  if (process.platform !== 'win32') {
    try {
      accessSync(binaryPath, fsConstants.X_OK);
    } catch {
      throw new Error(`Gecko binary is not executable: ${binaryPath}`);
    }
  }

  const session = String(options.session ?? `live-${process.pid}-${randomBytes(4).toString('hex')}`)
    .replace(/[^a-zA-Z0-9._-]/g, '-')
    .slice(0, 64);
  // Enforce exact same token validation as startIpcDaemon & bin/cli.mjs (reject whitespace-only / untrimmed credentials!)
  const authToken = options.authToken === undefined
    ? randomBytes(24).toString('hex')
    : validateAuthToken(options.authToken, 'authToken');
  const endpoint = defaultIpcEndpoint(session);
  const headless = options.headless !== false;
  const allowPrivileged = options.allowPrivileged === true;
  const routinesFile = options.routinesFile ? path.resolve(String(options.routinesFile)) : null;
  const allowedAddonDirs = validateAllowedDirsOption(options.allowedAddonDirs, 'allowedAddonDirs');
  const allowedUploadDirs = validateAllowedDirsOption(options.allowedUploadDirs, 'allowedUploadDirs');

  // Pre-launch zero-credential occupied-endpoint check: NEVER transmit authToken to an existing server!
  if (await probeEndpointOccupied(endpoint, 300)) {
    const err = new Error(`IPC endpoint "${endpoint}" is already occupied by another process; use a unique --session or stop the existing host`);
    err.code = 'EADDRINUSE';
    throw err;
  }

  const ephemeralProfile = !options.profileDir;
  let profileDir = null;
  let readyDir = null;
  let proc = null;
  let procExited = false;
  let exitResolve = () => {};
  const exitWaitPromise = new Promise((r) => { exitResolve = r; });
  const exitCallbacks = new Set();
  let closePromise = null;

  const close = () => {
    if (closePromise) return closePromise;
    closePromise = cleanupLauncherResources({
      proc,
      procExited,
      exitWaitPromise,
      profileDir,
      ephemeralProfile,
      keepProfile: options.keepProfile === true,
      readyDir,
    });
    return closePromise;
  };

  try {
    profileDir = ephemeralProfile
      ? mkdtempSync(path.join(tmpdir(), 'floorp-agent-profile-'))
      : path.resolve(String(options.profileDir));
    assertNotPrimaryProfileDir(profileDir);
    ensureRealDirectoryNoSymlink(profileDir, 'Profile directory');

    readyDir = mkdtempSync(path.join(tmpdir(), 'floorp-agent-ready-'));
    const readyFile = path.join(readyDir, 'ready.json');
    const launchNonce = randomBytes(16).toString('hex');

    // Package addon/ into isolated profile extensions/ directory without following symlinks!
    const extDir = path.join(profileDir, 'extensions');
    ensureRealDirectoryNoSymlink(extDir, 'Profile extensions directory');
    writeFileNoFollowAtomic(extDir, 'agent-native@floorp.local.xpi', buildXpiBuffer(addonDir), 0o600);

    // Write directHostConfig (NO authToken on disk; allowedAddonDirs & allowedUploadDirs encoded as JSON arrays!)
    const directConfig = {
      nodePath: process.execPath,
      cliPath,
      session,
      allowPrivileged,
      ...(routinesFile ? { routinesFile } : {}),
      ...(allowedUploadDirs.length > 0 ? { allowedUploadDirs } : {}),
    };

    const userJsLines = [
      'user_pref("extensions.experiments.enabled", true);',
      'user_pref("xpinstall.signatures.required", false);',
      'user_pref("extensions.autoDisableScopes", 0);',
      'user_pref("extensions.enabledScopes", 15);',
      'user_pref("extensions.startupScanScopes", 15);',
      'user_pref("privacy.userContext.enabled", true);',
      'user_pref("privacy.userContext.ui.enabled", true);',
      'user_pref("browser.tabs.unloadOnLowMemory", true);',
      'user_pref("browser.shell.checkDefaultBrowser", false);',
      'user_pref("browser.startup.page", 0);',
      'user_pref("browser.startup.homepage_override.mstone", "ignore");',
      'user_pref("datareporting.policy.firstRunURL", "");',
      'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);',
      'user_pref("browser.aboutwelcome.enabled", false);',
      'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);',
      'user_pref("dom.disable_open_during_load", false);',
      `user_pref("extensions.agentNative.directHostConfig", ${JSON.stringify(JSON.stringify(directConfig))});`,
      // Always write effective JSON arrays (including "[]") so reused profiles revoke previously authorized roots!
      `user_pref("extensions.agentNative.allowedAddonDirs", ${JSON.stringify(JSON.stringify(allowedAddonDirs))});`,
      `user_pref("extensions.agentNative.allowedUploadDirs", ${JSON.stringify(JSON.stringify(allowedUploadDirs))});`,
    ];
    writeFileNoFollowAtomic(profileDir, 'user.js', `${userJsLines.join('\n')}\n`, 0o600);

    const args = ['-no-remote', '-profile', profileDir];
    if (headless) args.push('-headless');
    args.push('about:blank');

    const childEnv = {
      ...process.env,
      FLOORP_AGENT_LAUNCH_NONCE: launchNonce,
      FLOORP_AGENT_READY_FILE: readyFile,
    };
    if (authToken) childEnv.FLOORP_AGENT_TOKEN = authToken;
    else delete childEnv.FLOORP_AGENT_TOKEN;

    proc = spawn(binaryPath, args, {
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: headless,
      detached: process.platform !== 'win32',
    });

    let spawnError = null;
    proc.once('error', (err) => {
      spawnError = err;
      procExited = true;
      exitResolve();
    });
    proc.once('exit', (code, signal) => {
      procExited = true;
      exitResolve();
      for (const cb of [...exitCallbacks]) {
        try { cb({ code, signal }); } catch {}
      }
    });

    const logs = [];
    const pushLog = (chunk) => {
      const str = chunk.toString('utf8');
      if (logs.length < 200) logs.push(str);
    };
    proc.stdout?.on('data', pushLog);
    proc.stderr?.on('data', pushLog);

    // Phase 1 of handshake: wait for OUR OWN spawned native-host to atomically create readyFile (ZERO token sent yet!)
    const startupTimeoutMs = Number(options.startupTimeoutMs ?? 30_000);
    const deadline = Date.now() + startupTimeoutMs;
    let hostReady = null;

    while (Date.now() < deadline) {
      if (spawnError) {
        throw new Error(`Failed to spawn Gecko binary "${binaryPath}": ${spawnError.message}`);
      }
      if (procExited || proc.exitCode !== null) {
        throw new Error(`Gecko process exited prematurely (code=${proc.exitCode}) before native host became ready.\nLogs:\n${logs.join('').slice(-2000)}`);
      }
      if (existsSync(readyFile)) {
        try {
          const st = lstatSync(readyFile);
          if (!st.isSymbolicLink() && st.isFile()) {
            const parsed = JSON.parse(readFileSync(readyFile, 'utf8'));
            if (parsed && parsed.launchNonce === launchNonce && parsed.endpoint === endpoint && Number.isInteger(parsed.pid)) {
              hostReady = parsed;
              break;
            }
          }
        } catch {
          // Wait briefly if file write is still flushing
        }
      }
      await new Promise(r => setTimeout(r, 150));
    }

    if (!hostReady) {
      throw new Error(`Timed out after ${startupTimeoutMs}ms waiting for spawned native-host readiness handshake on ${endpoint}.\nLogs:\n${logs.join('').slice(-2000)}`);
    }

    // Phase 2 of handshake: NOW verify authenticated system.health echoes our exact launchNonce!
    let health = null;
    let reqSeq = 1;
    while (Date.now() < deadline) {
      if (spawnError) {
        throw new Error(`Failed to spawn Gecko binary "${binaryPath}": ${spawnError.message}`);
      }
      if (procExited || proc.exitCode !== null) {
        throw new Error(`Gecko process exited prematurely (code=${proc.exitCode}) during health verification.\nLogs:\n${logs.join('').slice(-2000)}`);
      }
      try {
        const reply = await sendIpcRequest(
          endpoint,
          { jsonrpc: '2.0', id: reqSeq++, method: METHODS.HEALTH, params: {} },
          { authToken, timeoutMs: 2500 },
        );
        if (reply?.result?.ok && reply.result.engine === 'gecko-native-addon' && reply.result.launchNonce === launchNonce) {
          health = reply.result;
          break;
        }
      } catch {
        // Retry briefly if bridge listener is finishing initial attach
      }
      await new Promise(r => setTimeout(r, 250));
    }

    if (!health) {
      throw new Error(`Timed out after ${startupTimeoutMs}ms waiting for verified live Gecko health with matching launchNonce on ${endpoint}.\nLogs:\n${logs.join('').slice(-2000)}`);
    }

    // Remove temporary readyDir once handshake succeeded
    try { rmSync(readyDir, { recursive: true, force: true }); } catch {}
    readyDir = null;

    return {
      binaryPath,
      profileDir,
      session,
      endpoint,
      authToken,
      launchNonce,
      headless,
      pid: proc.pid,
      nativeHostPid: hostReady.pid,
      health,
      onExit(cb) {
        if (procExited) {
          try { cb({ code: proc.exitCode, signal: null }); } catch {}
          return () => {};
        }
        exitCallbacks.add(cb);
        return () => exitCallbacks.delete(cb);
      },
      async invoke(method, params = {}, callOpts = {}) {
        const reply = await sendIpcRequest(
          endpoint,
          { jsonrpc: '2.0', id: reqSeq++, method, params },
          { authToken, timeoutMs: callOpts.timeoutMs ?? 30_000 },
        );
        if (reply.error) {
          const err = new Error(reply.error.message);
          err.rpcCode = reply.error.code;
          err.rpcData = reply.error.data;
          throw err;
        }
        return reply.result;
      },
      getLogs() {
        return logs.join('');
      },
      close,
    };
  } catch (err) {
    await close();
    throw err;
  }
}
