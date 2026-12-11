#!/usr/bin/env node
/**
 * Gecko Agent-Native CLI (Floorp & Firefox ESR).
 * Commands:
 *   serve [--port 0] [--connect <pipe>]  Control & Token-Savings Workbench (hardened HTTP)
 *   native-host [--session live]         Live Firefox/Floorp Native Messaging <-> IPC broker
 *   daemon [--session default]           Warm local IPC daemon (offline simulator)
 *   mcp [--connect <pipe>]               MCP JSON-RPC 2.0 stdio server
 *   rpc <method> [json] [--connect <p>]  Invoke a single RPC on a live IPC daemon
 *   install-plan [--write-dir <dir>]     Preview or stage Floorp/ESR attachment files
 *   doctor [--connect <pipe>] [--json]   Validate Node, add-on files, launchers, and live IPC pipe
 *   soak [--cycles 500]                  Run offline simulator bounded-memory soak test
 */

import { randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, constants as fsConstants, existsSync, fstatSync, openSync, readFileSync, realpathSync, statSync, writeSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { fileURLToPath } from 'node:url';
import { FloorpNativeRuntime } from '../host/browser-simulator.mjs';
import { buildInstallPlan, stageInstallFiles } from '../host/installer.mjs';
import { defaultIpcEndpoint, sendIpcRequest, startIpcDaemon, validateAuthToken } from '../host/ipc-server.mjs';
import { discoverGeckoBinaries, launchGeckoBrowser } from '../host/launcher.mjs';
import { LiveNativeMessagingBridge } from '../host/live-bridge.mjs';
import { createMcpHandler } from '../host/mcp-server.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy, SAFE_DEFAULT_CAPABILITIES } from '../protocol/capabilities.mjs';
import {
  clampFiniteInt,
  createErrorResponse,
  ERROR_CODES,
  MAX_IPC_LINE_BYTES,
  METHODS,
  VALID_METHOD_SET,
} from '../protocol/schema.mjs';
import { buildAriaSnapshot } from '../snapshot-engine/aria-tree.mjs';
import { diffAriaSnapshots } from '../snapshot-engine/diff-engine.mjs';
import { extractReadableMarkdown } from '../snapshot-engine/readability.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const UI_DIR = path.join(REPO_ROOT, 'ui');

const BOOLEAN_FLAGS = new Set(['json', 'no-open', 'allow-privileged', 'headless', 'help', 'auto-launch']);
const REPEATABLE_FLAGS = new Set(['allow-upload-dir']);

export function parseArgs(argv) {
  const args = argv.slice(2);
  let cmd = args[0] ?? 'help';
  // Firefox Native Messaging launches `<hostPath> <manifestPath.json> <extensionId>` directly
  if (cmd.endsWith('.json') || cmd === 'agent-native@floorp.local') {
    return { cmd: 'native-host', positionals: args, flags: Object.create(null) };
  }
  const positionals = [];
  const flags = Object.create(null);
  const assignFlag = (key, val) => {
    if (REPEATABLE_FLAGS.has(key)) {
      if (!Array.isArray(flags[key])) flags[key] = [];
      flags[key].push(val);
    } else {
      flags[key] = val;
    }
  };
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 2) {
        const key = a.slice(2, eq);
        const val = a.slice(eq + 1);
        if (BOOLEAN_FLAGS.has(key)) {
          const low = val.toLowerCase();
          if (low === 'true' || low === '1') flags[key] = true;
          else if (low === 'false' || low === '0') flags[key] = false;
          else throw new Error(`Invalid boolean value for --${key}: "${val}" (expected true/false/1/0)`);
        } else {
          assignFlag(key, val);
        }
        continue;
      }
      const key = a.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        assignFlag(key, next);
        i++;
      } else {
        assignFlag(key, true);
      }
    } else {
      positionals.push(a);
    }
  }
  return { cmd, positionals, flags };
}

export function resolveAuthToken(flags, env = process.env) {
  if (flags['token-file'] !== undefined) {
    if (typeof flags['token-file'] !== 'string' || !flags['token-file'].trim()) {
      throw new Error('--token-file requires a file path');
    }
    const tf = path.resolve(flags['token-file'].trim());
    // Open ONCE with O_NOFOLLOW (where supported) and validate via fstatSync on the opened descriptor!
    const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
    let fd = null;
    try {
      fd = openSync(tf, openFlags);
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new Error(`--token-file must reference a regular file: ${tf}`);
      }
      if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
        throw new Error(`--token-file must not be group/world readable (set chmod 0600): ${tf}`);
      }
      const raw = readFileSync(fd, 'utf8').replace(/\r?\n$/, '');
      return validateAuthToken(raw, '--token-file');
    } finally {
      if (fd !== null) {
        try { closeSync(fd); } catch {}
      }
    }
  }
  if (flags.token !== undefined) {
    if (typeof flags.token !== 'string') {
      throw new Error('--token requires a string credential');
    }
    return validateAuthToken(flags.token, '--token');
  }
  if (env.FLOORP_AGENT_TOKEN !== undefined && env.FLOORP_AGENT_TOKEN !== '') {
    return validateAuthToken(env.FLOORP_AGENT_TOKEN, 'FLOORP_AGENT_TOKEN');
  }
  return undefined;
}

function writeReadyHandshakeIfRequested(endpoint) {
  const readyFile = process.env.FLOORP_AGENT_READY_FILE;
  if (!readyFile || !readyFile.trim()) return;
  const payload = JSON.stringify({
    ok: true,
    pid: process.pid,
    endpoint,
    launchNonce: process.env.FLOORP_AGENT_LAUNCH_NONCE || null,
  });
  const flags = fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd = null;
  try {
    fd = openSync(readyFile, flags, 0o600);
    const buf = Buffer.from(payload, 'utf8');
    let written = 0;
    while (written < buf.length) {
      written += writeSync(fd, buf, written, buf.length - written);
    }
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch {}
    }
  }
}

function readBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(val);
    };
    req.on('data', (c) => {
      if (settled) return;
      total += c.length;
      if (total > maxBytes) {
        const err = new Error('Request body exceeds 1 MiB limit');
        err.statusCode = 413;
        finish(err);
        req.pause();
        return;
      }
      chunks.push(c);
    });
    req.once('end', () => finish(null, Buffer.concat(chunks).toString('utf8')));
    req.once('aborted', () => finish(new Error('Client aborted request body')));
    req.once('close', () => {
      if (!req.complete) finish(new Error('Connection closed before request body completed'));
    });
    req.once('error', (err) => finish(err));
  });
}

export function resolveRoutinesFileFlag(flags) {
  if (flags['routines-file'] === undefined) return undefined;
  if (typeof flags['routines-file'] !== 'string' || !flags['routines-file'].trim()) {
    throw new Error('--routines-file requires a non-empty file path argument');
  }
  return flags['routines-file'].trim();
}

export function resolveAllowUploadDirsFlag(flags) {
  const raw = flags['allow-upload-dir'];
  if (raw === undefined) return [];
  const list = Array.isArray(raw) ? raw : [raw];
  const out = [];
  for (const item of list) {
    if (typeof item !== 'string' || !item.trim()) {
      throw new Error('--allow-upload-dir requires a non-empty local directory path');
    }
    out.push(path.resolve(item.trim()));
  }
  return out;
}

function computeRpcTimeoutMs(msg) {
  const requested = Number(msg?.params?.timeoutMs ?? 0);
  const waitMs = Number.isFinite(requested) && requested > 0 ? Math.min(requested, 120_000) : 0;
  return Math.max(30_000, waitMs + 10_000);
}

function createRemoteRuntimeProxy(endpoint, authToken = undefined) {
  return {
    handleJsonRpc(msg) {
      return sendIpcRequest(endpoint, msg, { authToken, timeoutMs: computeRpcTimeoutMs(msg) });
    },
    async invoke(method, params = {}) {
      const msg = { jsonrpc: '2.0', id: Date.now(), method, params };
      const reply = await sendIpcRequest(endpoint, msg, { authToken, timeoutMs: computeRpcTimeoutMs(msg) });
      if (reply.error) throw new Error(reply.error.message);
      return reply.result;
    },
    getHumanHandoffs() {
      return [];
    },
  };
}

/**
 * Lazy on-demand Gecko launcher proxy for stdio MCP clients.
 * `initialize` and `tools/list` never spawn a browser; the first real browser_* tool call
 * launches an isolated Floorp/Firefox ESR instance with an ephemeral per-process session token
 * and reuses it until close() or unexpected browser exit.
 */
export function createAutoLaunchRuntimeProxy(options = {}, launchFn = launchGeckoBrowser, sendFn = sendIpcRequest) {
  let launched = null;
  let launchPromise = null;
  let closed = false;

  async function ensureLaunched() {
    if (closed) {
      throw new Error('MCP browser proxy is shutting down');
    }
    if (launched) return launched;
    if (launchPromise) return launchPromise;

    const sessionToken = options.authToken || randomBytes(24).toString('hex');
    const session = options.session || `mcp-${process.pid}-${randomBytes(4).toString('hex')}`;
    const p = Promise.resolve().then(() => launchFn({
      repoRoot: options.repoRoot ?? REPO_ROOT,
      browser: options.browser,
      binaryPath: options.binaryPath,
      profileDir: options.profileDir,
      headless: options.headless !== false,
      session,
      allowPrivileged: Boolean(options.allowPrivileged),
      allowedUploadDirs: Array.isArray(options.allowedUploadDirs) ? options.allowedUploadDirs : [],
      authToken: sessionToken,
      routinesFile: options.routinesFile,
    }));
    launchPromise = p;
    try {
      const instance = await p;
      if (closed) {
        await instance.close?.().catch(() => {});
        throw new Error('MCP browser proxy closed during browser startup');
      }
      launched = instance;
      if (typeof instance.onExit === 'function') {
        instance.onExit(() => {
          if (launched === instance) launched = null;
        });
      }
      return instance;
    } finally {
      if (launchPromise === p) launchPromise = null;
    }
  }

  return {
    async handleJsonRpc(msg) {
      try {
        const live = await ensureLaunched();
        return await sendFn(live.endpoint, msg, {
          authToken: live.authToken,
          timeoutMs: computeRpcTimeoutMs(msg),
        });
      } catch (err) {
        return createErrorResponse(
          msg?.id ?? null,
          ERROR_CODES.INTERNAL_ERROR,
          err instanceof Error ? err.message : String(err),
        );
      }
    },
    async invoke(method, params = {}) {
      const msg = { jsonrpc: '2.0', id: Date.now(), method, params };
      const reply = await this.handleJsonRpc(msg);
      if (reply.error) throw new Error(reply.error.message);
      return reply.result;
    },
    getHumanHandoffs() {
      return [];
    },
    async close() {
      closed = true;
      const pending = launchPromise;
      const current = launched;
      launched = null;
      if (current) {
        await current.close?.().catch(() => {});
      }
      if (pending) {
        try {
          const late = await pending;
          await late?.close?.().catch(() => {});
        } catch {}
      }
    },
  };
}

function isAllowedLoopbackHost(hostHeader, actualPort) {
  if (!hostHeader) return false;
  return hostHeader === `127.0.0.1:${actualPort}` || hostHeader === `localhost:${actualPort}`;
}

function isAllowedOrigin(originHeader, actualPort) {
  if (!originHeader) return true;
  return originHeader === `http://127.0.0.1:${actualPort}` || originHeader === `http://localhost:${actualPort}`;
}

/**
 * Byte-length-safe constant-time token comparison (immune to multi-byte UTF-8 RangeError crashes).
 */
export function tokensMatch(expected, actual) {
  if (typeof actual !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(actual, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

const SECURITY_HEADERS = Object.freeze({
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
});

export async function startWorkbenchServer(runtime, port = 0) {
  const sessionToken = randomBytes(24).toString('hex');
  let actualPort = port;

  const staticFiles = new Map([
    ['/styles.css', { file: path.join(UI_DIR, 'styles.css'), type: 'text/css; charset=utf-8' }],
    ['/app.js', { file: path.join(UI_DIR, 'app.js'), type: 'application/javascript; charset=utf-8' }],
  ]);

  const server = http.createServer(async (req, res) => {
    try {
      // Defense against DNS rebinding: strictly require loopback Host matching bound port
      if (!isAllowedLoopbackHost(req.headers.host, actualPort)) {
        res.writeHead(403, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'Forbidden Host header (DNS rebinding guard)' }));
        return;
      }

      const url = new URL(req.url ?? '/', `http://127.0.0.1:${actualPort}`);

      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
        const rawHtml = readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
        const injected = rawHtml.replace('</head>', `  <meta name="agent-token" content="${sessionToken}">\n</head>`);
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        });
        res.end(injected);
        return;
      }

      if (req.method === 'GET' && staticFiles.has(url.pathname)) {
        const meta = staticFiles.get(url.pathname);
        res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': meta.type });
        res.end(readFileSync(meta.file));
        return;
      }

      // All /api/* endpoints require Origin check + per-boot X-Agent-Token (prevents GET & POST CSRF!)
      if (url.pathname.startsWith('/api/')) {
        if (!isAllowedOrigin(req.headers.origin, actualPort)) {
          res.writeHead(403, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'Forbidden cross-origin API request' }));
          return;
        }
        if (!tokensMatch(sessionToken, req.headers['x-agent-token'])) {
          res.writeHead(401, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'Missing or invalid X-Agent-Token header' }));
          return;
        }
      }

      if (req.method === 'GET' && url.pathname === '/api/state') {
        // Strictly read-only queries (PREFS_LIST + PAGE_PEEK_SNAPSHOT) so dashboard polling
        // NEVER invalidates live agent @eN refs or churns preference snapshots!
        const [health, tabs, containers, cookies, prefsRes, addons, harStats, harExport, routines, routineSuggestions, siteMemory] = await Promise.all([
          runtime.invoke(METHODS.HEALTH),
          runtime.invoke(METHODS.TABS_LIST),
          runtime.invoke(METHODS.CONTAINERS_LIST),
          runtime.invoke(METHODS.COOKIES_LIST).catch(() => []),
          runtime.invoke(METHODS.PREFS_LIST),
          runtime.invoke(METHODS.ADDONS_LIST),
          runtime.invoke(METHODS.HAR_STATS),
          runtime.invoke(METHODS.HAR_EXPORT, { scrubSecrets: true, passive: true }),
          runtime.invoke(METHODS.ROUTINES_LIST).catch(() => []),
          runtime.invoke(METHODS.ROUTINES_SUGGEST).catch(() => []),
          runtime.invoke(METHODS.ROUTINES_SITE_MEMORY).catch(() => []),
        ]);

        const primaryTabId = Array.isArray(tabs) && tabs.length > 0 ? tabs[0].tabId : null;
        let readView = null;
        let actView = null;
        if (primaryTabId !== null) {
          [readView, actView] = await Promise.all([
            runtime.invoke(METHODS.PAGE_READ, { tabId: primaryTabId, passive: true }).catch(() => null),
            runtime.invoke(METHODS.PAGE_PEEK_SNAPSHOT, { tabId: primaryTabId }).catch(() => null),
          ]);
        }
        const memory = await runtime.invoke(METHODS.MEMORY_STATS);

        res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({
          health,
          memory,
          tabs,
          containers,
          cookies,
          prefs: prefsRes?.prefs ?? [],
          addons,
          harStats,
          harEntries: harExport?.log?.entries ?? [],
          routines,
          routineSuggestions,
          siteMemory,
          readView,
          actView,
          handoffs: typeof runtime.getHumanHandoffs === 'function' ? runtime.getHumanHandoffs() : [],
          installPlan: buildInstallPlan(REPO_ROOT),
        }));
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/rpc') {
        let raw;
        try {
          raw = await readBody(req);
        } catch (bodyErr) {
          const code = bodyErr?.statusCode ?? 400;
          res.writeHead(code, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: bodyErr instanceof Error ? bodyErr.message : String(bodyErr) }));
          return;
        }
        try {
          const msg = JSON.parse(raw);
          const reply = await runtime.handleJsonRpc(msg);
          res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify(reply));
        } catch (err) {
          res.writeHead(400, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
        }
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/sandbox/analyze') {
        let raw;
        try {
          raw = await readBody(req);
        } catch (bodyErr) {
          const code = bodyErr?.statusCode ?? 400;
          res.writeHead(code, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: bodyErr instanceof Error ? bodyErr.message : String(bodyErr) }));
          return;
        }
        try {
          const body = JSON.parse(raw);
          const html = String(body.html ?? '');
          const pageUrl = String(body.url ?? 'https://custom.local/page');
          const read = extractReadableMarkdown(html, { url: pageUrl });
          const act = buildAriaSnapshot(html, { url: pageUrl, snapshotVersion: 1 });
          const mutated = html.includes('</button>')
            ? html.replace('</button>', ' (updated)</button>')
            : `${html}<button>Confirm</button>`;
          const act2 = buildAriaSnapshot(mutated, { url: pageUrl, snapshotVersion: 2 });
          const diff = diffAriaSnapshots(act, act2);
          res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ read, act, diff }));
        } catch (err) {
          res.writeHead(400, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
        }
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/demo/self-heal') {
        // Strictly restrict synthetic HTML demo to local offline simulator so it NEVER navigates
        // a live connected Floorp/Firefox browser or pollutes an explicit --routines-file!
        if (!(runtime instanceof FloorpNativeRuntime)) {
          res.writeHead(400, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'Self-heal demo is only available in local offline simulator mode (refusing to mutate a connected live browser)' }));
          return;
        }
        let tempTabId = null;
        try {
          const mutatedHtml = `<!doctype html><html><head><title>Checkout Orders — Ops Portal (v2 UI)</title></head><body>
            <div class="banner"><button type="button" aria-label="Dismiss announcement">Dismiss announcement</button><a href="/changelog">What's new</a></div>
            <main>
              <h1>Pending Orders</h1>
              <div class="toolbar">
                <input type="search" name="q" aria-label="Search orders" placeholder="Filter ID...">
                <select name="status" aria-label="Webhook status"><option value="all">All</option><option value="failed">Failed</option></select>
                <input type="checkbox" name="dryrun" aria-label="Dry run mode">
                <button type="button" aria-label="Retry selected webhooks">Retry selected webhooks</button>
                <button type="button" disabled aria-label="Delete archive">Delete archive</button>
              </div>
            </main>
          </body></html>`;
          const opened = await runtime.invoke(METHODS.TABS_OPEN, {
            url: 'https://ops.example.test/orders',
            cookieStoreId: 'firefox-container-1',
            html: mutatedHtml,
          });
          tempTabId = opened.tabId;
          const runRes = await runtime.invoke(METHODS.ROUTINES_RUN, {
            routineId: 'replay-failed-webhooks',
            tabId: tempTabId,
            args: { status: 'failed' },
            autoHeal: true,
            autoPatch: !runtime.isRoutinesPersistent,
            dryRunHeals: runtime.isRoutinesPersistent,
          });
          res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify(runRes));
        } catch (err) {
          res.writeHead(400, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
        } finally {
          if (tempTabId !== null) {
            await runtime.invoke(METHODS.TABS_CLOSE, { tabId: tempTabId }).catch(() => {});
          }
        }
        return;
      }

      res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'Not found' }));
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(502, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Internal workbench error' }));
      }
    }
  });

  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;

  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  const addr = server.address();
  actualPort = typeof addr === 'object' && addr ? addr.port : port;
  return { server, url: `http://127.0.0.1:${actualPort}`, port: actualPort, sessionToken };
}

async function runDoctor(flags, authToken = undefined) {
  const endpoint = flags.connect ? String(flags.connect) : defaultIpcEndpoint(flags.session ?? 'live');
  const checks = [];
  const major = Number(process.versions.node.split('.')[0]);
  checks.push({ check: 'node-version', ok: major >= 22, detail: `Node ${process.version} (v24 recommended for unflagged --permission)` });

  for (const rel of [
    'addon/manifest.json',
    'addon/experiment/schema.json',
    'addon/experiment/api.js',
    'addon/actors/AgentNativeParent.sys.mjs',
    'addon/actors/AgentNativeChild.sys.mjs',
    'addon/background.js',
    'bin/native-host.cmd',
    'bin/native-host.sh',
  ]) {
    const ok = existsSync(path.join(REPO_ROOT, rel));
    checks.push({ check: `file:${rel}`, ok, detail: ok ? 'present' : 'missing' });
  }

  if (process.platform !== 'win32') {
    const shPath = path.join(REPO_ROOT, 'bin', 'native-host.sh');
    let execOk = false;
    try {
      execOk = (statSync(shPath).mode & 0o111) !== 0;
    } catch {
      execOk = false;
    }
    checks.push({
      check: 'launcher-executable:bin/native-host.sh',
      ok: execOk,
      detail: execOk ? 'executable bit set' : 'missing +x permission; run chmod +x bin/native-host.sh',
    });
  }

  let liveReachable = false;
  let liveDetail = 'No live daemon listening on endpoint (expected when Floorp/Firefox add-on is not currently attached)';
  try {
    const res = await sendIpcRequest(endpoint, { jsonrpc: '2.0', id: 1, method: METHODS.HEALTH, params: {} }, { timeoutMs: 800, authToken });
    if (res?.result?.ok) {
      liveReachable = true;
      liveDetail = `Connected to ${res.result.engine ?? 'runtime'} at ${endpoint}`;
    } else if (res?.error) {
      liveDetail = `Endpoint reachable but returned error ${res.error.code}: ${res.error.message}`;
    }
  } catch {
    // Offline is expected before browser attachment
  }
  checks.push({ check: 'ipc-live-endpoint', ok: liveReachable, optional: true, detail: liveDetail });

  const requiredOk = checks.filter(c => !c.optional).every(c => c.ok);
  return { ok: requiredOk, endpoint, checks };
}

async function runSoak(cycles = 500) {
  const runtime = new FloorpNativeRuntime({
    maxActiveTabs: 8,
    harOptions: { maxEntries: 128, maxTotalBytes: 256 * 1024, maxBodyBytesPerEntry: 4096 },
  });
  const startMem = process.memoryUsage();
  let totalRawTokens = 0;
  let totalReadTokens = 0;
  let totalActTokens = 0;

  for (let i = 0; i < cycles; i++) {
    const opened = await runtime.invoke(METHODS.TABS_OPEN, {
      url: `https://soak.example.test/page-${i}`,
      cookieStoreId: i % 2 === 0 ? 'firefox-container-1' : 'firefox-container-2',
      html: `<html><head><title>Item ${i}</title><style>${'.x{padding:4px}'.repeat(40)}</style><script>${'var n=1;'.repeat(60)}</script></head><body><main><h1>Item ${i}</h1><p>Bounded soak check #${i}.</p><button aria-label="Approve ${i}">Approve</button><a href="/item/${i}">Details</a></main></body></html>`,
    });
    const read = await runtime.invoke(METHODS.PAGE_READ, { tabId: opened.tabId });
    const act = await runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: opened.tabId });
    totalRawTokens += read.savings.rawTokens;
    totalReadTokens += read.savings.compactTokens;
    totalActTokens += act.savings.compactTokens;
    await runtime.invoke(METHODS.TABS_NAVIGATE, {
      tabId: opened.tabId,
      url: `https://soak.example.test/page-${i}/next`,
      html: `<html><head><title>Item ${i} Done</title></head><body><main><button aria-label="Done ${i}">Done</button></main></body></html>`,
    });
    await runtime.invoke(METHODS.TABS_CLOSE, { tabId: opened.tabId });
  }

  const endStats = await runtime.invoke(METHODS.MEMORY_STATS);
  const readReductionPct = Number((((totalRawTokens - totalReadTokens) / Math.max(1, totalRawTokens)) * 100).toFixed(2));
  const actReductionPct = Number((((totalRawTokens - totalActTokens) / Math.max(1, totalRawTokens)) * 100).toFixed(2));
  return {
    mode: 'offline-simulator-soak',
    cycles,
    readReductionPct,
    actReductionPct,
    harCurrentBytes: endStats.har.currentBytes,
    harMaxTotalBytes: endStats.har.maxTotalBytes,
    harEvictedTotal: endStats.har.evictedTotal,
    activeRefCountAfterClose: endStats.activeRefCount,
    heapDeltaMiB: Number(((endStats.heapUsedBytes - startMem.heapUsed) / (1024 * 1024)).toFixed(2)),
  };
}

async function main() {
  const { cmd, positionals, flags } = parseArgs(process.argv);
  const authToken = resolveAuthToken(flags);
  const routinesFile = resolveRoutinesFileFlag(flags);
  const allowedUploadDirs = resolveAllowUploadDirsFlag(flags);
  const policy = createCapabilityPolicy(
    flags['allow-privileged'] === true ? ALL_CAPABILITIES : SAFE_DEFAULT_CAPABILITIES,
    { allowedUploadDirs },
  );

  if (cmd === 'serve') {
    const runtime = flags.connect
      ? createRemoteRuntimeProxy(String(flags.connect), authToken)
      : new FloorpNativeRuntime({ policy: createCapabilityPolicy(ALL_CAPABILITIES), routinesFile });
    const port = clampFiniteInt(flags.port, 0, 0, 65535, 'port');
    const { url } = await startWorkbenchServer(runtime, port);
    console.log(`Gecko Agent-Native Workbench listening at ${url}`);
    return;
  }

  if (cmd === 'daemon') {
    const runtime = new FloorpNativeRuntime({ policy, routinesFile });
    const endpoint = flags.endpoint ?? defaultIpcEndpoint(flags.session ?? 'default');
    const daemon = await startIpcDaemon(runtime, { endpoint, authToken });
    console.log(`Gecko Agent-Native IPC daemon listening on ${daemon.endpoint} (privileged=${Boolean(flags['allow-privileged'])}, auth=${daemon.authRequired})`);
    process.on('SIGINT', async () => { await daemon.close(); process.exit(0); });
    return;
  }

  if (cmd === 'native-host') {
    const endpoint = flags.endpoint ?? defaultIpcEndpoint(flags.session ?? 'live');
    const bridge = new LiveNativeMessagingBridge(process.stdin, process.stdout, { policy, routinesFile });
    const daemon = await startIpcDaemon(bridge, { endpoint, authToken });
    writeReadyHandshakeIfRequested(daemon.endpoint);
    const shutdown = async () => {
      bridge.close();
      await daemon.close();
      process.exit(0);
    };
    process.stdin.once('end', shutdown);
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
    return;
  }

  if (cmd === 'mcp') {
    if (flags['auto-launch'] === true && flags.connect) {
      throw new Error('Cannot combine --auto-launch with --connect');
    }
    const runtime = flags['auto-launch'] === true
      ? createAutoLaunchRuntimeProxy({
          repoRoot: REPO_ROOT,
          browser: typeof flags.browser === 'string' ? flags.browser : undefined,
          binaryPath: typeof flags.binary === 'string' ? flags.binary : undefined,
          profileDir: typeof flags.profile === 'string' ? flags.profile : undefined,
          headless: flags.headless !== false,
          session: typeof flags.session === 'string' ? flags.session : undefined,
          allowPrivileged: flags['allow-privileged'] === true,
          allowedUploadDirs,
          authToken,
          routinesFile,
        })
      : flags.connect
        ? createRemoteRuntimeProxy(String(flags.connect), authToken)
        : new FloorpNativeRuntime({ policy, routinesFile });
    const handleMcp = createMcpHandler(runtime);
    const decoder = new StringDecoder('utf8');
    let buf = '';
    const dispatchLine = (line) => {
      void (async () => {
        try {
          const msg = JSON.parse(line);
          const reply = await handleMcp(msg);
          if (reply !== undefined) {
            process.stdout.write(`${JSON.stringify(reply)}\n`);
          }
        } catch (err) {
          process.stdout.write(`${JSON.stringify(createErrorResponse(null, ERROR_CODES.PARSE_ERROR, err instanceof Error ? err.message : 'Invalid JSON'))}\n`);
        }
      })();
    };
    process.stdin.on('data', (chunk) => {
      buf += decoder.write(chunk);
      if (Buffer.byteLength(buf, 'utf8') > MAX_IPC_LINE_BYTES) {
        buf = '';
        process.stdout.write(`${JSON.stringify(createErrorResponse(null, ERROR_CODES.MESSAGE_TOO_LARGE, 'MCP stdio line exceeds max byte cap'))}\n`);
        return;
      }
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        dispatchLine(line);
      }
    });
    const shutdown = async () => {
      if (typeof runtime.close === 'function') {
        await runtime.close().catch(() => {});
      }
      process.exit(0);
    };
    process.stdin.once('end', shutdown);
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
    return;
  }

  if (cmd === 'rpc') {
    const method = positionals[0];
    if (!method || !VALID_METHOD_SET.has(method)) {
      throw new Error(`Invalid or missing RPC method "${String(method ?? '')}". See README.md for valid methods.`);
    }
    const params = positionals[1] ? JSON.parse(positionals[1]) : {};
    const endpoint = flags.connect ? String(flags.connect) : defaultIpcEndpoint(flags.session ?? 'live');
    const reply = await sendIpcRequest(endpoint, { jsonrpc: '2.0', id: 1, method, params }, { authToken });
    console.log(JSON.stringify(reply, null, 2));
    return;
  }

  if (cmd === 'doctor') {
    const report = await runDoctor(flags, authToken);
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'install-plan') {
    if (flags['write-dir']) {
      const staged = stageInstallFiles(REPO_ROOT, String(flags['write-dir']));
      console.log(JSON.stringify(staged, null, 2));
      return;
    }
    const plan = buildInstallPlan(REPO_ROOT);
    if (flags.json) {
      console.log(JSON.stringify(plan, null, 2));
    } else {
      console.log('=== Gecko Agent-Native Attachment Plan (Floorp & Firefox ESR) ===\n');
      for (const s of plan.steps) console.log(s);
      console.log('\n--- user.js snippet ---\n' + plan.userJsSnippet);
      console.log('\n--- Native Messaging manifest ---\n' + JSON.stringify(plan.nativeManifest, null, 2));
    }
    return;
  }

  if (cmd === 'launch') {
    if (!authToken) {
      throw new Error([
        'Refusing to launch without an explicit session credential (keeps secrets out of argv and ensures client RPCs can authenticate).',
        'Set FLOORP_AGENT_TOKEN in your environment first:',
        '  PowerShell: $env:FLOORP_AGENT_TOKEN = "your-secret-token"; node bin/cli.mjs launch --browser floorp --headless',
        '  bash/zsh:   export FLOORP_AGENT_TOKEN="your-secret-token" && node bin/cli.mjs launch --browser floorp --headless',
        'Or pass --token-file <path> pointing to a 0600 credential file.',
      ].join('\n'));
    }
    const launched = await launchGeckoBrowser({
      repoRoot: REPO_ROOT,
      browser: typeof flags.browser === 'string' ? flags.browser : undefined,
      binaryPath: typeof flags.binary === 'string' ? flags.binary : undefined,
      profileDir: typeof flags.profile === 'string' ? flags.profile : undefined,
      headless: flags.headless === true,
      session: typeof flags.session === 'string' ? flags.session : undefined,
      allowPrivileged: flags['allow-privileged'] === true,
      allowedUploadDirs,
      authToken,
      routinesFile,
    });
    console.log(JSON.stringify({
      ok: true,
      binaryPath: launched.binaryPath,
      profileDir: launched.profileDir,
      endpoint: launched.endpoint,
      session: launched.session,
      headless: launched.headless,
      pid: launched.pid,
      authRequired: Boolean(launched.authToken),
      health: launched.health,
    }, null, 2));
    const shutdown = async () => {
      await launched.close();
      process.exit(0);
    };
    launched.onExit(({ code }) => {
      const exitStatus = typeof code === 'number' && code !== 0 ? code : 0;
      void launched.close().finally(() => process.exit(exitStatus));
    });
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  if (cmd === 'soak') {
    const cycles = clampFiniteInt(flags.cycles, 500, 10, 50_000, 'cycles');
    const report = await runSoak(cycles);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log([
    'Gecko Agent-Native CLI (Floorp & Firefox ESR)',
    '  node bin/cli.mjs launch [--browser floorp] [--headless] [--session live] [--allow-privileged] Launch isolated live Gecko browser (zero registry)',
    '  node bin/cli.mjs serve [--port 0] [--connect <pipe>] [--routines-file <p>]    Control & Token-Savings Workbench',
    '  node bin/cli.mjs native-host [--session live] [--allow-privileged] [--routines-file <p>] Live Native Messaging <-> IPC broker',
    '  node bin/cli.mjs daemon [--session default] [--allow-privileged] [--routines-file <p>]   Warm local IPC daemon (offline simulator)',
    '  node bin/cli.mjs mcp [--auto-launch --browser floorp --headless | --connect <pipe>] MCP JSON-RPC 2.0 stdio server',
    '  node bin/cli.mjs rpc <method> [json] [--connect <pipe>]                       Invoke a single RPC on a live IPC daemon',
    '  node bin/cli.mjs doctor [--connect <pipe>] [--json]                           Check files, launchers, and live IPC health',
    '  node bin/cli.mjs install-plan [--write-dir <dir>]                             Preview or stage Floorp/ESR attachment files',
    '  node bin/cli.mjs soak [--cycles 500]                                          Run offline simulator bounded-memory soak',
  ].join('\n'));
}

const invokedDirectly = Boolean(process.argv[1]) && (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
})();

if (invokedDirectly) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
