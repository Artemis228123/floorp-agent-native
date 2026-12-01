/**
 * Zero-Dependency Isolated Gecko Browser Launcher (Floorp & Firefox ESR / Dev / Nightly).
 *
 * Features:
 *  - Pure Node.js v24 Store-mode ZIP/XPI packager (zero npm packages, zero external zip tools)
 *  - Auto-discovers Floorp, Firefox Unbranded ESR, Firefox Developer Edition, or Nightly
 *  - Never mutates standard user profile directories or the Windows Registry
 *  - Passes session `authToken` strictly via inherited `FLOORP_AGENT_TOKEN` env var (never written to user.js/prefs.js)
 *  - Polls live `system.health` over the authenticated Named Pipe / 0600 Unix Socket until Gecko responds
 *  - Cleanly shuts down the browser process tree and cleans up ephemeral profiles on `close()`
 */

import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { METHODS } from '../protocol/schema.mjs';
import { defaultIpcEndpoint, sendIpcRequest } from './ipc-server.mjs';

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

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function collectFilesRecursive(rootDir, curDir = rootDir, out = []) {
  for (const entry of readdirSync(curDir, { withFileTypes: true })) {
    const full = path.join(curDir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursive(rootDir, full, out);
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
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
        rel: String(rel).replace(/\\/g, '/'),
        data: Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8'),
      }));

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

export function assertNotPrimaryProfileDir(profileDir) {
  let resolved = path.resolve(profileDir);
  if (existsSync(resolved)) {
    try {
      resolved = realpathSync(resolved);
    } catch {
      // Fall back to lexical resolution if realpath fails
    }
  }
  const norm = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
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
    let resolvedRoot = path.resolve(root);
    if (existsSync(resolvedRoot)) {
      try { resolvedRoot = realpathSync(resolvedRoot); } catch {}
    }
    const base = process.platform === 'win32' ? resolvedRoot.toLowerCase() : resolvedRoot;
    if (norm === base || norm.startsWith(`${base}${path.sep}`)) {
      throw new Error(`Refusing to launch directly inside primary browser profile root "${root}"; pass an isolated directory instead`);
    }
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
  if (!existsSync(binaryPath)) {
    throw new Error(`Gecko binary not found: ${binaryPath}`);
  }

  const ephemeralProfile = !options.profileDir;
  const profileDir = ephemeralProfile
    ? mkdtempSync(path.join(tmpdir(), 'floorp-agent-profile-'))
    : path.resolve(String(options.profileDir));
  assertNotPrimaryProfileDir(profileDir);
  mkdirSync(profileDir, { recursive: true, mode: 0o700 });

  const session = String(options.session ?? `live-${process.pid}-${randomBytes(4).toString('hex')}`)
    .replace(/[^a-zA-Z0-9._-]/g, '-')
    .slice(0, 64);
  const authToken = options.authToken !== undefined
    ? (options.authToken ? String(options.authToken) : undefined)
    : randomBytes(24).toString('hex');
  const endpoint = defaultIpcEndpoint(session);
  const headless = options.headless !== false;
  const allowPrivileged = options.allowPrivileged === true;
  const routinesFile = options.routinesFile ? path.resolve(String(options.routinesFile)) : null;
  const allowedAddonDirs = Array.isArray(options.allowedAddonDirs) ? options.allowedAddonDirs.map(d => path.resolve(String(d))) : [];

  // Package addon/ into isolated profile extensions/ directory (zero registry edits!)
  const extDir = path.join(profileDir, 'extensions');
  mkdirSync(extDir, { recursive: true, mode: 0o700 });
  const xpiPath = path.join(extDir, 'agent-native@floorp.local.xpi');
  writeFileSync(xpiPath, buildXpiBuffer(addonDir));

  // Write directHostConfig (NO authToken stored on disk — passed strictly via env.FLOORP_AGENT_TOKEN!)
  const directConfig = {
    nodePath: process.execPath,
    cliPath,
    session,
    allowPrivileged,
    ...(routinesFile ? { routinesFile } : {}),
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
    ...(allowedAddonDirs.length > 0
      ? [`user_pref("extensions.agentNative.allowedAddonDirs", ${JSON.stringify(allowedAddonDirs.join(';'))});`]
      : []),
  ];
  writeFileSync(path.join(profileDir, 'user.js'), `${userJsLines.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });

  const args = ['-no-remote', '-profile', profileDir];
  if (headless) args.push('-headless');
  args.push('about:blank');

  const childEnv = { ...process.env };
  if (authToken) childEnv.FLOORP_AGENT_TOKEN = authToken;
  else delete childEnv.FLOORP_AGENT_TOKEN;

  const proc = spawn(binaryPath, args, {
    env: childEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: headless,
  });

  const logs = [];
  const pushLog = (chunk) => {
    const str = chunk.toString('utf8');
    if (logs.length < 200) logs.push(str);
  };
  proc.stdout?.on('data', pushLog);
  proc.stderr?.on('data', pushLog);

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    if (proc.exitCode === null && !proc.killed) {
      if (process.platform === 'win32' && proc.pid) {
        // Kill entire Gecko process tree cleanly (parent + Fission content + native-host child)
        try {
          execFileSync('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { stdio: 'ignore' });
        } catch {
          try { proc.kill('SIGKILL'); } catch {}
        }
      } else {
        try { proc.kill('SIGTERM'); } catch {}
        await new Promise((resolve) => {
          const t = setTimeout(() => {
            try { proc.kill('SIGKILL'); } catch {}
            resolve();
          }, 3000);
          proc.once('exit', () => { clearTimeout(t); resolve(); });
        });
      }
    }
    if (ephemeralProfile && options.keepProfile !== true) {
      // Brief pause on Windows so released file handles unlock SQLite files cleanly
      await new Promise(r => setTimeout(r, 250));
      try { rmSync(profileDir, { recursive: true, force: true }); } catch {}
    }
  };

  // Wait for live Gecko add-on -> Subprocess native-host -> IPC pipe handshake!
  const startupTimeoutMs = Number(options.startupTimeoutMs ?? 30_000);
  const deadline = Date.now() + startupTimeoutMs;
  let health = null;
  let reqSeq = 1;

  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      await close();
      throw new Error(`Gecko process exited prematurely (code=${proc.exitCode}) before IPC became ready.\nLogs:\n${logs.join('').slice(-2000)}`);
    }
    try {
      const reply = await sendIpcRequest(
        endpoint,
        { jsonrpc: '2.0', id: reqSeq++, method: METHODS.HEALTH, params: {} },
        { authToken, timeoutMs: 1200 },
      );
      if (reply?.result?.ok) {
        health = reply.result;
        break;
      }
    } catch {
      // Pipe not ready yet
    }
    await new Promise(r => setTimeout(r, 350));
  }

  if (!health) {
    await close();
    throw new Error(`Timed out after ${startupTimeoutMs}ms waiting for live Gecko IPC on ${endpoint}.\nLogs:\n${logs.join('').slice(-2000)}`);
  }

  return {
    binaryPath,
    profileDir,
    session,
    endpoint,
    authToken,
    headless,
    pid: proc.pid,
    health,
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
}
