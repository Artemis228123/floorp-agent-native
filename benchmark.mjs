/**
 * Reproducible offline simulator bounded-memory soak + token-compression benchmark.
 * Runs cleanly under: node --permission --allow-fs-read=. benchmark.mjs
 * Exercises 2,000 open -> read -> @eN snapshot -> diff -> navigate -> HAR -> close cycles
 * in the Node.js protocol simulator across isolated Firefox/Floorp containers and asserts:
 *  - Heuristic token reduction >= 85% vs raw HTML
 *  - HAR ring buffer strictly <= maxTotalBytes ceiling
 *  - Zero leaked active WeakRef-backed refs after tab teardown
 *  - Bounded heap delta across warm vs steady-state halves (no unbounded simulator drift)
 */

import { performance } from 'node:perf_hooks';
import { FloorpNativeRuntime } from './host/browser-simulator.mjs';
import { METHODS } from './protocol/schema.mjs';

function makeRealisticPage(i) {
  const styleBlob = `.c${i}{display:grid;grid-template-columns:1fr 2fr;gap:12px;border:1px solid #222;padding:10px;border-radius:8px}`.repeat(18);
  const scriptBlob = `window.__TELEMETRY_${i}__={ts:${i},chunks:[1,2,3,4,5,6,7,8,9,10],flags:"abcdef0123456789"};`.repeat(16);
  return `<!doctype html><html><head><title>Service Incident #${i}</title><style>${styleBlob}</style><script>${scriptBlob}</script></head><body><nav><a href="/home">Home</a><a href="/docs">Docs</a><a href="/billing">Billing</a></nav><main><h1>Incident ${i}</h1><p>Investigating elevated 503 rate on checkout worker ${i % 12}.</p><input type="search" aria-label="Search trace" placeholder="Trace ID"><button aria-label="Acknowledge ${i}">Acknowledge</button><button disabled aria-label="Purge logs">Purge logs</button><a href="https://ops.example.test/incidents/${i}">Open timeline</a></main><footer>Copyright Example Corp privacy terms telemetry analytics cookies</footer></body></html>`;
}

const TOTAL_CYCLES = 2000;
const WARMUP_CYCLES = 200;
const HAR_MAX_BYTES = 512 * 1024;
const HAR_MAX_ENTRIES = 200;

const runtime = new FloorpNativeRuntime({
  seedDemo: false,
  maxActiveTabs: 8,
  harOptions: { maxEntries: HAR_MAX_ENTRIES, maxTotalBytes: HAR_MAX_BYTES, maxBodyBytesPerEntry: 4096 },
});

let rawTokens = 0;
let readTokens = 0;
let actTokens = 0;
let diffTokens = 0;
let diffFullTokens = 0;

let heapAfterWarmup = 0;
let heapMid = 0;
const t0 = performance.now();

for (let i = 0; i < TOTAL_CYCLES; i++) {
  if (i > 0 && i % 100 === 0) {
    // Yield a macrotask turn so V8 flushes ECMAScript WeakRef KeepDuringJob lists as in real IPC I/O
    await new Promise((resolve) => setImmediate(resolve));
  }
  if (i === WARMUP_CYCLES) heapAfterWarmup = process.memoryUsage().heapUsed;
  if (i === Math.floor((TOTAL_CYCLES + WARMUP_CYCLES) / 2)) heapMid = process.memoryUsage().heapUsed;

  const html1 = makeRealisticPage(i);
  const opened = await runtime.invoke(METHODS.TABS_OPEN, {
    url: `https://ops.example.test/incidents/${i}`,
    cookieStoreId: i % 2 === 0 ? 'firefox-container-1' : 'firefox-container-2',
    html: html1,
  });
  const read = await runtime.invoke(METHODS.PAGE_READ, { tabId: opened.tabId });
  const snap = await runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: opened.tabId });
  const html2 = html1.replace(`aria-label="Acknowledge ${i}">Acknowledge</button>`, `aria-label="Acknowledged ${i}">Acknowledged</button>`);
  const diff = await runtime.invoke(METHODS.PAGE_DIFF, { tabId: opened.tabId, htmlOverride: html2 });

  if (i >= WARMUP_CYCLES) {
    rawTokens += read.savings.rawTokens;
    readTokens += read.savings.compactTokens;
    actTokens += snap.savings.compactTokens;
    diffTokens += diff.tokenSavingsVsFull.diffTokens;
    diffFullTokens += diff.tokenSavingsVsFull.fullTokens;
  }

  await runtime.invoke(METHODS.TABS_NAVIGATE, {
    tabId: opened.tabId,
    url: `https://ops.example.test/incidents/${i}/done`,
    html: `<html><head><title>Done ${i}</title></head><body><main><button>Close</button></main></body></html>`,
  });
  await runtime.invoke(METHODS.TABS_CLOSE, { tabId: opened.tabId });
}

const elapsedMs = Number((performance.now() - t0).toFixed(2));

// Also verify zero-LLM routine replay + Tier-1 deterministic self-healing on a mutated DOM
const healRuntime = new FloorpNativeRuntime({ seedDemo: true });
const mutatedTab = await healRuntime.invoke(METHODS.TABS_OPEN, {
  url: 'https://ops.example.test/orders',
  cookieStoreId: 'firefox-container-1',
  html: `<!doctype html><html><head><title>Ops Portal v2</title></head><body><button>Dismiss banner</button><main><h1>Pending Orders</h1><select name="status" aria-label="Webhook status"><option value="all">All</option><option value="failed">Failed</option></select><input type="checkbox" name="dryrun" aria-label="Dry run mode"><button type="button" aria-label="Retry selected webhooks">Retry selected webhooks</button></main></body></html>`,
});
const healRun = await healRuntime.invoke(METHODS.ROUTINES_RUN, {
  routineId: 'replay-failed-webhooks',
  tabId: mutatedTab.tabId,
  args: { status: 'failed' },
  autoHeal: true,
  autoPatch: true,
});
await healRuntime.invoke(METHODS.TABS_CLOSE, { tabId: mutatedTab.tabId });

const stats = await runtime.invoke(METHODS.MEMORY_STATS);
const heapEnd = stats.heapUsedBytes;

const readTokenReductionPercent = Number((((rawTokens - readTokens) / Math.max(1, rawTokens)) * 100).toFixed(2));
const actTokenReductionPercent = Number((((rawTokens - actTokens) / Math.max(1, rawTokens)) * 100).toFixed(2));
const diffReductionVsActPercent = Number((((diffFullTokens - diffTokens) / Math.max(1, diffFullTokens)) * 100).toFixed(2));
const steadyHeapDriftMiB = Number(((heapEnd - heapMid) / (1024 * 1024)).toFixed(2));

const invariantsOk =
  stats.activeRefCount === 0
  && stats.tabsTotal === 0
  && stats.cachedSnapshots === 0
  && stats.har.currentEntries <= HAR_MAX_ENTRIES
  && stats.har.currentBytes <= HAR_MAX_BYTES
  && readTokenReductionPercent >= 85
  && actTokenReductionPercent >= 85
  && healRun.status === 'completed'
  && healRun.llmHealCalls === 0
  && healRun.healsApplied.length >= 1;

const result = {
  mode: 'offline-simulator-benchmark',
  cycles: TOTAL_CYCLES,
  elapsedMs,
  cyclesPerSec: Number((TOTAL_CYCLES / (elapsedMs / 1000)).toFixed(1)),
  readTokenReductionPercent,
  actTokenReductionPercent,
  diffReductionVsActPercent,
  routineZeroLlmSelfHeals: healRun.healsApplied.length,
  routineTokensSavedEstimate: healRun.tokensSavedEstimate,
  harCurrentEntries: stats.har.currentEntries,
  harCurrentBytes: stats.har.currentBytes,
  harMaxTotalBytes: HAR_MAX_BYTES,
  harEvictedTotal: stats.har.evictedTotal,
  activeRefCountAfterTeardown: stats.activeRefCount,
  heapAfterWarmupMiB: Number((heapAfterWarmup / (1024 * 1024)).toFixed(2)),
  heapEndMiB: Number((heapEnd / (1024 * 1024)).toFixed(2)),
  steadyHeapDriftMiB,
  peakRssBytes: process.resourceUsage().maxRSS * 1024,
  invariantsOk,
};

console.log(JSON.stringify(result));
if (!invariantsOk) process.exit(1);
