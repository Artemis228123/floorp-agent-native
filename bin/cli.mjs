#!/usr/bin/env node
/**
 * Floorp Agent-Native CLI.
 * Commands:
 *   serve [--port 0] [--no-open]   Launch local interactive Control & Token-Savings Workbench
 *   daemon [--session default]     Run warm local IPC daemon (Named Pipe / Unix socket)
 *   mcp                            Run MCP stdio server for external AI coding agents
 *   native-host                    Run Firefox/Floorp Native Messaging stdio host
 *   install-plan [--json]          Print safe Floorp attachment manifest, registry & user.js plan
 *   soak [--cycles 500]            Run zero-memory-leak soak stress test and print telemetry
 */

import { readFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FloorpNativeRuntime } from '../host/browser-simulator.mjs';
import { buildInstallPlan } from '../host/installer.mjs';
import { defaultIpcEndpoint, startIpcDaemon } from '../host/ipc-server.mjs';
import { createMcpHandler } from '../host/mcp-server.mjs';
import { attachNativeMessagingStreams } from '../host/native-messaging.mjs';
import { METHODS } from '../protocol/schema.mjs';
import { buildAriaSnapshot } from '../snapshot-engine/aria-tree.mjs';
import { diffAriaSnapshots } from '../snapshot-engine/diff-engine.mjs';
import { extractReadableMarkdown } from '../snapshot-engine/readability.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const UI_DIR = path.join(REPO_ROOT, 'ui');

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0] ?? 'help';
  const flags = Object.create(null);
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = args[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    }
  }
  return { cmd, flags };
}

function readBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) {
        req.destroy();
        reject(new Error('Request body exceeds 1 MiB limit'));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

export async function startWorkbenchServer(runtime, port = 0) {
  const staticFiles = new Map([
    ['/', { file: path.join(UI_DIR, 'index.html'), type: 'text/html; charset=utf-8' }],
    ['/index.html', { file: path.join(UI_DIR, 'index.html'), type: 'text/html; charset=utf-8' }],
    ['/styles.css', { file: path.join(UI_DIR, 'styles.css'), type: 'text/css; charset=utf-8' }],
    ['/app.js', { file: path.join(UI_DIR, 'app.js'), type: 'application/javascript; charset=utf-8' }],
  ]);

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && staticFiles.has(url.pathname)) {
      const meta = staticFiles.get(url.pathname);
      res.writeHead(200, { 'Content-Type': meta.type, 'Cache-Control': 'no-store' });
      res.end(readFileSync(meta.file));
      return;
    }

    if (req.method === 'GET' && url.pathname === '/api/state') {
      const [health, tabs, containers, cookies, prefs, addons, harStats] = await Promise.all([
        runtime.invoke(METHODS.HEALTH),
        runtime.invoke(METHODS.TABS_LIST),
        runtime.invoke(METHODS.CONTAINERS_LIST),
        runtime.invoke(METHODS.COOKIES_LIST),
        runtime.invoke(METHODS.PREFS_SNAPSHOT),
        runtime.invoke(METHODS.ADDONS_LIST),
        runtime.invoke(METHODS.HAR_STATS),
      ]);
      const primaryTabId = tabs[0]?.tabId ?? 1;
      const [readView, actView, harExport] = await Promise.all([
        runtime.invoke(METHODS.PAGE_READ, { tabId: primaryTabId }),
        runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: primaryTabId }),
        runtime.invoke(METHODS.HAR_EXPORT, { scrubSecrets: true }),
      ]);
      const memory = await runtime.invoke(METHODS.MEMORY_STATS);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        health,
        memory,
        tabs,
        containers,
        cookies,
        prefs: prefs.prefs,
        addons,
        harStats,
        harEntries: harExport.log.entries,
        readView,
        actView,
        handoffs: runtime.getHumanHandoffs(),
        installPlan: buildInstallPlan(REPO_ROOT),
      }));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/rpc') {
      try {
        const raw = await readBody(req);
        const msg = JSON.parse(raw);
        const reply = await runtime.handleJsonRpc(msg);
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(reply));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    if (req.method === 'POST' && url.pathname === '/api/sandbox/analyze') {
      try {
        const raw = await readBody(req);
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
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ read, act, diff }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      }
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  return { server, url: `http://127.0.0.1:${actualPort}`, port: actualPort };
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
  const { cmd, flags } = parseArgs(process.argv);

  if (cmd === 'serve') {
    const runtime = new FloorpNativeRuntime();
    const port = Number(flags.port ?? 0);
    const { url } = await startWorkbenchServer(runtime, port);
    console.log(`Floorp Agent-Native Workbench listening at ${url}`);
    return;
  }

  if (cmd === 'daemon') {
    const runtime = new FloorpNativeRuntime();
    const endpoint = flags.endpoint ?? defaultIpcEndpoint(flags.session ?? 'default');
    const daemon = await startIpcDaemon(runtime, { endpoint });
    console.log(`Floorp Agent-Native IPC daemon listening on ${daemon.endpoint}`);
    process.on('SIGINT', async () => { await daemon.close(); process.exit(0); });
    return;
  }

  if (cmd === 'mcp') {
    const runtime = new FloorpNativeRuntime();
    const handleMcp = createMcpHandler(runtime);
    let buf = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', async (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const msg = JSON.parse(line);
        const reply = await handleMcp(msg);
        process.stdout.write(`${JSON.stringify(reply)}\n`);
      }
    });
    return;
  }

  if (cmd === 'native-host') {
    const runtime = new FloorpNativeRuntime();
    attachNativeMessagingStreams(process.stdin, process.stdout, (msg) => runtime.handleJsonRpc(msg));
    return;
  }

  if (cmd === 'install-plan') {
    const plan = buildInstallPlan(REPO_ROOT);
    if (flags.json) {
      console.log(JSON.stringify(plan, null, 2));
    } else {
      console.log('=== Floorp Agent-Native Attachment Plan ===\n');
      for (const s of plan.steps) console.log(s);
      console.log('\n--- user.js snippet ---\n' + plan.userJsSnippet);
      console.log('\n--- Native Messaging manifest ---\n' + JSON.stringify(plan.nativeManifest, null, 2));
    }
    return;
  }

  if (cmd === 'soak') {
    const cycles = Math.max(10, Number(flags.cycles ?? 500));
    const report = await runSoak(cycles);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log([
    'Floorp Agent-Native CLI',
    '  node bin/cli.mjs serve [--port 0] [--no-open]   Interactive Control & Token-Savings Workbench',
    '  node bin/cli.mjs daemon [--session default]     Warm local Named Pipe / Unix Socket IPC daemon',
    '  node bin/cli.mjs mcp                            MCP JSON-RPC stdio server for external agents',
    '  node bin/cli.mjs native-host                    Firefox/Floorp Native Messaging stdio host',
    '  node bin/cli.mjs install-plan [--json]          Print Floorp profile & Native Messaging setup plan',
    '  node bin/cli.mjs soak [--cycles 500]            Run bounded-memory leak soak benchmark',
  ].join('\n'));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
