import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import http from 'node:http';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createAutoLaunchRuntimeProxy, parseArgs, startWorkbenchServer } from '../../bin/cli.mjs';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { defaultIpcEndpoint, sendIpcRequest, startIpcDaemon } from '../../host/ipc-server.mjs';
import { createMcpHandler } from '../../host/mcp-server.mjs';
import { attachNativeMessagingStreams, encodeNativeMessage, NativeMessageDecoder } from '../../host/native-messaging.mjs';
import { createRequest, ERROR_CODES, METHODS } from '../../protocol/schema.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function rawHttp(port, { method = 'GET', reqPath = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

test('End-to-end IPC daemon (with authToken), Native Messaging bridge, MCP 2.0 compliance, containers, cookies, prefs, addons, HAR, human handoff, Workbench auth, and doctor CLI', async (t) => {
  const runtime = new FloorpNativeRuntime();
  const endpoint = defaultIpcEndpoint(`test-${process.pid}-${Date.now()}`);
  const ipcToken = 'test-ipc-secret-token-1234';
  const daemon = await startIpcDaemon(runtime, { endpoint, authToken: ipcToken });
  t.after(() => daemon.close());

  const rpc = (id, method, params) => sendIpcRequest(endpoint, createRequest(id, method, params), { authToken: ipcToken });

  // 0. IPC daemon rejects unauthenticated calls when authToken is configured
  const unauthIpc = await sendIpcRequest(endpoint, createRequest(99, METHODS.HEALTH));
  assert.equal(unauthIpc.error.code, ERROR_CODES.AUTH_REQUIRED);

  // 1. Named Pipe / Unix Socket IPC health & native container/cookie isolation
  const health = await rpc(1, METHODS.HEALTH);
  assert.equal(health.result.ok, true);
  assert.equal(health.result.devToolsAttached, false);
  assert.equal(health.result.cdpAttached, false);

  const container = await rpc(2, METHODS.CONTAINERS_CREATE, {
    name: 'Research Isolated', color: 'purple', icon: 'fence',
  });
  const storeId = container.result.cookieStoreId;
  assert.match(storeId, /^firefox-container-/);

  await rpc(3, METHODS.COOKIES_SET, {
    name: 'research_tok', value: 'isolated-val-1', domain: 'docs.example.test', cookieStoreId: storeId,
  });
  const scopedCookies = await rpc(4, METHODS.COOKIES_LIST, { cookieStoreId: storeId });
  assert.equal(scopedCookies.result.length, 1);
  assert.equal(scopedCookies.result[0].name, 'research_tok');
  const defaultCookies = await rpc(5, METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-default' });
  assert.equal(defaultCookies.result.length, 0, 'container cookies must not bleed into default store');

  // 2. Native prefs snapshot/set/restore + monotonic snapshot IDs across >20 snapshots
  const snap = await rpc(6, METHODS.PREFS_SNAPSHOT, { prefix: 'floorp.' });
  await rpc(7, METHODS.PREFS_SET, { name: 'floorp.agent.tokenMode', value: 'diff' });
  assert.equal((await rpc(8, METHODS.PREFS_GET, { name: 'floorp.agent.tokenMode' })).result.value, 'diff');
  await rpc(9, METHODS.PREFS_RESTORE, { snapshotId: snap.result.snapshotId });
  assert.equal((await rpc(10, METHODS.PREFS_GET, { name: 'floorp.agent.tokenMode' })).result.value, 'read');

  const seenSnapIds = new Set();
  for (let i = 0; i < 25; i++) {
    const s = await rpc(200 + i, METHODS.PREFS_SNAPSHOT, { prefix: 'floorp.' });
    assert.equal(seenSnapIds.has(s.result.snapshotId), false, 'snapshot IDs must never collide after cap eviction');
    seenSnapIds.add(s.result.snapshotId);
  }

  const installed = await rpc(11, METHODS.ADDONS_INSTALL, {
    id: 'helper@example.local', name: 'Helper', filePath: 'helper.xpi', temporary: true,
  });
  assert.equal(installed.result.enabled, true);
  await rpc(12, METHODS.ADDONS_SET_ENABLED, { addonId: 'helper@example.local', enabled: false });
  const addons = await rpc(13, METHODS.ADDONS_LIST);
  assert.equal(addons.result.find(a => a.id === 'helper@example.local').enabled, false);

  // 3. Focus-free background tab, fail-fast obscured click, and human-gate handoff
  const bgTab = await rpc(14, METHODS.TABS_OPEN, {
    url: 'https://portal.example.test/auth',
    cookieStoreId: storeId,
    html: '<html><head><title>Check</title></head><body><main><h1>Verify you are human</h1><div class="cf-turnstile"></div><button aria-label="Blocked" data-obscured-by="overlay">Blocked</button></main></body></html>',
  });
  assert.equal(bgTab.result.backgroundMode, true);
  const pageSnap = await rpc(15, METHODS.PAGE_SNAPSHOT, { tabId: bgTab.result.tabId });
  const obscuredAct = await rpc(16, METHODS.PAGE_ACT, {
    tabId: bgTab.result.tabId, ref: pageSnap.result.nodes[0].ref, action: 'click',
  });
  assert.equal(obscuredAct.error.code, ERROR_CODES.ELEMENT_OBSCURED);

  const agentRun = await rpc(17, METHODS.AGENT_RUN, {
    tabId: bgTab.result.tabId, prompt: 'Continue past portal page', viewMode: 'read',
  });
  assert.equal(agentRun.result.status, 'awaiting_human');
  assert.equal(agentRun.result.handoffTriggered, true);

  // 4. Native Messaging binary stdio stream roundtrip
  const inStream = new PassThrough();
  const outStream = new PassThrough();
  const bridge = attachNativeMessagingStreams(inStream, outStream, (msg) => runtime.handleJsonRpc(msg));
  const nmReply = await new Promise((resolve) => {
    const dec = new NativeMessageDecoder();
    outStream.once('data', (chunk) => resolve(dec.push(chunk)[0]));
    inStream.write(encodeNativeMessage(createRequest(18, METHODS.HAR_STATS)));
  });
  bridge.detach();
  assert.equal(nmReply.id, 18);
  assert.ok(nmReply.result.maxTotalBytes > 0);

  // 5. MCP JSON-RPC 2.0 compliance (notifications silent, ping, tools/list, tools/call, invalid op rejected)
  const mcp = createMcpHandler(runtime);
  assert.equal(await mcp({ jsonrpc: '2.0', method: 'notifications/initialized' }), undefined, 'JSON-RPC 2.0 notifications must not emit a response');
  assert.deepEqual((await mcp({ jsonrpc: '2.0', id: 'p1', method: 'ping' })).result, {});
  const tools = await mcp({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.ok(tools.result.tools.length >= 15);
  assert.ok(tools.result.tools.some(tool => tool.name === 'browser_routines'));
  assert.ok(tools.result.tools.some(tool => tool.name === 'browser_wait'));
  const routinesCall = await mcp({ jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'browser_routines', arguments: { op: 'list' } } });
  const parsedRoutines = JSON.parse(routinesCall.result.content[0].text);
  assert.ok(parsedRoutines.some(r => r.id === 'replay-failed-webhooks'));
  const badOp = await mcp({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'browser_har', arguments: { op: 'bogus' } } });
  assert.equal(badOp.error.code, ERROR_CODES.INVALID_PARAMS);
  const harCall = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'browser_har', arguments: { op: 'export', scrubSecrets: true } } });
  const parsedHar = JSON.parse(harCall.result.content[0].text);
  assert.equal(parsedHar.log.version, '1.2');

  // 6. Hardened Workbench HTTP API: auth on GET /api/state, non-mutating snapshotEpoch, multi-byte token safety, HTTP 413, empty-tabs 200
  const wb = await startWorkbenchServer(runtime, 0);
  t.after(() => new Promise(r => wb.server.close(r)));

  const unauthState = await fetch(`${wb.url}/api/state`);
  assert.equal(unauthState.status, 401, 'GET /api/state must require X-Agent-Token');

  // Multi-byte UTF-8 token of same char length (48 chars = 96 UTF-8 bytes) must return 401 without crashing timingSafeEqual
  const utf8TokenRes = await rawHttp(wb.port, {
    method: 'GET',
    reqPath: '/api/state',
    headers: { Host: `127.0.0.1:${wb.port}`, 'X-Agent-Token': 'é'.repeat(48) },
  });
  assert.equal(utf8TokenRes.status, 401);

  const tabsBefore = (await rpc(301, METHODS.TABS_LIST)).result;
  const epochBefore = tabsBefore.find(x => x.tabId === 1).snapshotEpoch;
  const stateRes = await fetch(`${wb.url}/api/state`, { headers: { 'X-Agent-Token': wb.sessionToken } });
  assert.equal(stateRes.status, 200);
  assert.equal(stateRes.headers.get('x-content-type-options'), 'nosniff');
  const stateJson = await stateRes.json();
  assert.ok(stateJson.readView.savings.reductionPercent > 50);
  assert.ok(stateJson.actView.nodes.length > 0);
  const tabsAfter = (await rpc(302, METHODS.TABS_LIST)).result;
  assert.equal(tabsAfter.find(x => x.tabId === 1).snapshotEpoch, epochBefore, 'GET /api/state must be non-mutating and preserve active ref epochs');

  // Passive GET /api/state must NOT wake discarded tabs or mutate cold-cache tabs!
  await rpc(303, METHODS.MEMORY_GC_TABS, { idleMs: 0 });
  const tabsDiscardedBefore = (await rpc(304, METHODS.TABS_LIST)).result;
  assert.equal(tabsDiscardedBefore.find(x => x.tabId === 1).discarded, true);
  const discardedStateRes = await fetch(`${wb.url}/api/state`, { headers: { 'X-Agent-Token': wb.sessionToken } });
  assert.equal(discardedStateRes.status, 200);
  const discardedState = await discardedStateRes.json();
  assert.equal(discardedState.readView.unavailable, true);
  assert.equal(discardedState.actView.unavailable, true);
  const tabsDiscardedAfter = (await rpc(305, METHODS.TABS_LIST)).result;
  assert.equal(tabsDiscardedAfter.find(x => x.tabId === 1).discarded, true, 'GET /api/state must not wake discarded tabs');

  // HTTP 413 when POST /api/rpc exceeds 1 MiB
  const hugeBody = 'a'.repeat(1_100_000);
  const tooLarge = await rawHttp(wb.port, {
    method: 'POST',
    reqPath: '/api/rpc',
    headers: {
      Host: `127.0.0.1:${wb.port}`,
      'Content-Type': 'application/json',
      'X-Agent-Token': wb.sessionToken,
    },
    body: hugeBody,
  });
  assert.equal(tooLarge.status, 413);

  // Empty-tabs GET /api/state degrades cleanly to 200 (not 500)
  for (const tab of tabsAfter) {
    await rpc(400 + tab.tabId, METHODS.TABS_CLOSE, { tabId: tab.tabId });
  }
  const emptyState = await fetch(`${wb.url}/api/state`, { headers: { 'X-Agent-Token': wb.sessionToken } });
  assert.equal(emptyState.status, 200);
  assert.equal((await emptyState.json()).tabs.length, 0);

  // 7. Doctor CLI self-check succeeds cleanly
  const doctorOut = execFileSync(process.execPath, [path.join(ROOT, 'bin', 'cli.mjs'), 'doctor', '--json'], { encoding: 'utf8' });
  const doctor = JSON.parse(doctorOut);
  assert.equal(doctor.ok, true);
  assert.ok(Array.isArray(doctor.checks) && doctor.checks.length >= 4);

  assert.equal(daemon.getActiveClientCount(), 0, 'all closed IPC sockets must be cleaned up');
});

test('MCP auto-launch proxy is lazy, coalesces concurrent first calls, recovers after exit, and cleans up on close', async () => {
  const parsed = parseArgs(['node', 'bin/cli.mjs', 'mcp', '--auto-launch', '--browser', 'floorp', '--headless']);
  assert.equal(parsed.cmd, 'mcp');
  assert.equal(parsed.flags['auto-launch'], true);
  assert.equal(parsed.flags.browser, 'floorp');
  assert.equal(parsed.flags.headless, true);

  let launches = 0;
  let closes = 0;
  let exitCb = null;
  const fakeLaunch = async (opts) => {
    launches++;
    assert.ok(typeof opts.authToken === 'string' && opts.authToken.length >= 32, 'ephemeral authToken generated');
    assert.equal(opts.headless, true);
    await new Promise(r => setTimeout(r, 20));
    return {
      endpoint: `pipe://fake-${launches}`,
      authToken: opts.authToken,
      onExit(cb) { exitCb = cb; },
      async close() { closes++; },
    };
  };
  const fakeSend = async (endpoint, msg, opts) => ({
    jsonrpc: '2.0',
    id: msg.id,
    result: { endpoint, method: msg.method, hasToken: Boolean(opts.authToken), timeoutMs: opts.timeoutMs },
  });

  const proxy = createAutoLaunchRuntimeProxy({ browser: 'floorp', headless: true }, fakeLaunch, fakeSend);
  const mcp = createMcpHandler(proxy);

  // initialize + tools/list must NOT launch a browser
  const initRes = await mcp({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  assert.equal(initRes.result.serverInfo.name, 'floorp-agent-native');
  const listRes = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.ok(listRes.result.tools.length >= 15);
  assert.equal(launches, 0, 'initialize/tools/list must stay lazy');

  // Two concurrent tool calls must coalesce into ONE single browser launch
  const [c1, c2] = await Promise.all([
    mcp({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'browser_tabs', arguments: { op: 'list' } } }),
    mcp({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'browser_containers', arguments: { op: 'list' } } }),
  ]);
  assert.equal(launches, 1, 'concurrent calls must share one launch');
  assert.equal(JSON.parse(c1.result.content[0].text).endpoint, 'pipe://fake-1');
  assert.equal(JSON.parse(c2.result.content[0].text).endpoint, 'pipe://fake-1');

  // Unexpected browser exit triggers clean re-launch on the next call
  exitCb({ code: 1, signal: null });
  const c3 = await mcp({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'browser_wait', arguments: { tabId: 1, timeoutMs: 25000 } } });
  assert.equal(launches, 2, 'must re-launch after browser exit');
  const p3 = JSON.parse(c3.result.content[0].text);
  assert.equal(p3.endpoint, 'pipe://fake-2');
  assert.equal(p3.timeoutMs, 35000, 'wait timeout must propagate to IPC call');

  await proxy.close();
  await proxy.close();
  assert.equal(closes, 1, 'close() must be idempotent');
});
