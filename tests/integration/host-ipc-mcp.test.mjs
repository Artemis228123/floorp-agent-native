import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { startWorkbenchServer } from '../../bin/cli.mjs';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { defaultIpcEndpoint, sendIpcRequest, startIpcDaemon } from '../../host/ipc-server.mjs';
import { createMcpHandler } from '../../host/mcp-server.mjs';
import { attachNativeMessagingStreams, encodeNativeMessage, NativeMessageDecoder } from '../../host/native-messaging.mjs';
import { createRequest, ERROR_CODES, METHODS } from '../../protocol/schema.mjs';

test('End-to-end IPC daemon, Native Messaging bridge, MCP tools, containers, cookies, prefs, addons, HAR, and human handoff', async (t) => {
  const runtime = new FloorpNativeRuntime();
  const endpoint = defaultIpcEndpoint(`test-${process.pid}-${Date.now()}`);
  const daemon = await startIpcDaemon(runtime, { endpoint });
  t.after(() => daemon.close());

  // 1. Named Pipe / Unix Socket IPC health & native container/cookie isolation
  const health = await sendIpcRequest(endpoint, createRequest(1, METHODS.HEALTH));
  assert.equal(health.result.ok, true);
  assert.equal(health.result.devToolsAttached, false);
  assert.equal(health.result.cdpAttached, false);

  const container = await sendIpcRequest(endpoint, createRequest(2, METHODS.CONTAINERS_CREATE, {
    name: 'Research Isolated', color: 'purple', icon: 'fence',
  }));
  const storeId = container.result.cookieStoreId;
  assert.match(storeId, /^firefox-container-/);

  await sendIpcRequest(endpoint, createRequest(3, METHODS.COOKIES_SET, {
    name: 'research_tok', value: 'isolated-val-1', domain: 'docs.example.test', cookieStoreId: storeId,
  }));
  const scopedCookies = await sendIpcRequest(endpoint, createRequest(4, METHODS.COOKIES_LIST, { cookieStoreId: storeId }));
  assert.equal(scopedCookies.result.length, 1);
  assert.equal(scopedCookies.result[0].name, 'research_tok');
  const defaultCookies = await sendIpcRequest(endpoint, createRequest(5, METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-default' }));
  assert.equal(defaultCookies.result.length, 0, 'container cookies must not bleed into default store');

  // 2. Native prefs snapshot/set/restore & addon lifecycle
  const snap = await sendIpcRequest(endpoint, createRequest(6, METHODS.PREFS_SNAPSHOT, { prefix: 'floorp.' }));
  await sendIpcRequest(endpoint, createRequest(7, METHODS.PREFS_SET, { name: 'floorp.agent.tokenMode', value: 'diff' }));
  assert.equal((await sendIpcRequest(endpoint, createRequest(8, METHODS.PREFS_GET, { name: 'floorp.agent.tokenMode' }))).result.value, 'diff');
  await sendIpcRequest(endpoint, createRequest(9, METHODS.PREFS_RESTORE, { snapshotId: snap.result.snapshotId }));
  assert.equal((await sendIpcRequest(endpoint, createRequest(10, METHODS.PREFS_GET, { name: 'floorp.agent.tokenMode' }))).result.value, 'read');

  const installed = await sendIpcRequest(endpoint, createRequest(11, METHODS.ADDONS_INSTALL, {
    id: 'helper@example.local', name: 'Helper', filePath: 'helper.xpi', temporary: true,
  }));
  assert.equal(installed.result.enabled, true);
  await sendIpcRequest(endpoint, createRequest(12, METHODS.ADDONS_SET_ENABLED, { addonId: 'helper@example.local', enabled: false }));
  const addons = await sendIpcRequest(endpoint, createRequest(13, METHODS.ADDONS_LIST));
  assert.equal(addons.result.find(a => a.id === 'helper@example.local').enabled, false);

  // 3. Focus-free background tab, fail-fast obscured click, and human-gate handoff
  const bgTab = await sendIpcRequest(endpoint, createRequest(14, METHODS.TABS_OPEN, {
    url: 'https://portal.example.test/auth',
    cookieStoreId: storeId,
    html: '<html><head><title>Check</title></head><body><main><h1>Verify you are human</h1><button aria-label="Blocked" data-obscured-by="overlay">Blocked</button></main></body></html>',
  }));
  assert.equal(bgTab.result.backgroundMode, true);
  const pageSnap = await sendIpcRequest(endpoint, createRequest(15, METHODS.PAGE_SNAPSHOT, { tabId: bgTab.result.tabId }));
  const obscuredAct = await sendIpcRequest(endpoint, createRequest(16, METHODS.PAGE_ACT, {
    tabId: bgTab.result.tabId, ref: pageSnap.result.nodes[0].ref, action: 'click',
  }));
  assert.equal(obscuredAct.error.code, ERROR_CODES.ELEMENT_OBSCURED);

  // Embedded agent runner detects human gate and triggers visible handoff rather than bypassing
  const agentRun = await sendIpcRequest(endpoint, createRequest(17, METHODS.AGENT_RUN, {
    tabId: bgTab.result.tabId, prompt: 'Continue past portal page', viewMode: 'read',
  }));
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

  // 5. MCP JSON-RPC handler & Workbench HTTP API
  const mcp = createMcpHandler(runtime);
  const tools = await mcp({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.ok(tools.result.tools.length >= 12);
  const harCall = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'browser_har', arguments: { op: 'export', scrubSecrets: true } } });
  const parsedHar = JSON.parse(harCall.result.content[0].text);
  assert.equal(parsedHar.log.version, '1.2');

  const wb = await startWorkbenchServer(runtime, 0);
  t.after(() => new Promise(r => wb.server.close(r)));
  const stateRes = await fetch(`${wb.url}/api/state`);
  assert.equal(stateRes.status, 200);
  const stateJson = await stateRes.json();
  assert.ok(stateJson.readView.savings.reductionPercent > 50);

  assert.equal(daemon.getActiveClientCount(), 0, 'all closed IPC sockets must be cleaned up');
});
