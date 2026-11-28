import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { resolveRoutinesFileFlag, startWorkbenchServer } from '../../bin/cli.mjs';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { stageInstallFiles } from '../../host/installer.mjs';
import { defaultIpcEndpoint, sendIpcRequest, startIpcDaemon } from '../../host/ipc-server.mjs';
import { LiveNativeMessagingBridge } from '../../host/live-bridge.mjs';
import { createMcpHandler } from '../../host/mcp-server.mjs';
import { attachNativeMessagingStreams, encodeNativeMessage, NativeMessageDecoder } from '../../host/native-messaging.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy } from '../../protocol/capabilities.mjs';
import { createRequest, ERROR_CODES, METHODS } from '../../protocol/schema.mjs';

function rawHttpRequest(port, { method = 'GET', reqPath = '/', headers = {}, body = null }) {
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

test('LiveNativeMessagingBridge enforces least-privilege defaults, container scope, UUID correlation, timeouts, planner execution, and mid-loop agent.cancel', async (t) => {
  const browserToHost = new PassThrough();
  const hostToBrowser = new PassThrough();
  const simulatedAddon = new FloorpNativeRuntime();

  const addonSide = attachNativeMessagingStreams(hostToBrowser, browserToHost, async (msg) => {
    if (msg.method === METHODS.PREFS_GET && msg.params?.name === 'simulate.timeout') {
      return undefined;
    }
    if (msg.method === METHODS.PAGE_WAIT_FOR && msg.params?.labelContains === 'SlowAppear') {
      await new Promise(r => setTimeout(r, 700));
      return { jsonrpc: '2.0', id: msg.id, result: { ok: true, matched: true, elapsedMs: 700, url: 'https://ops.example.test/orders' } };
    }
    return simulatedAddon.handleJsonRpc(msg);
  });
  t.after(() => addonSide.detach());

  let plannerSteps = 0;
  let cancelRunId = null;
  const bridge = new LiveNativeMessagingBridge(browserToHost, hostToBrowser, {
    timeoutMs: 600,
    planner: async ({ step, tabId, prompt }) => {
      plannerSteps++;
      if (prompt.includes('CANCEL_ME') && step === 2) {
        // Trigger cancellation before returning next step
        bridge.handleJsonRpc(createRequest('cancel', METHODS.AGENT_CANCEL, { runId: cancelRunId }));
        return { method: METHODS.PAGE_SNAPSHOT, params: { tabId } };
      }
      if (step === 2) return { method: METHODS.PAGE_SNAPSHOT, params: { tabId } };
      return { done: true, summary: `Planner completed cleanly after ${plannerSteps} calls.` };
    },
  });
  t.after(() => bridge.close());

  const endpoint = defaultIpcEndpoint(`live-bridge-${process.pid}-${Date.now()}`);
  const daemon = await startIpcDaemon(bridge, { endpoint });
  t.after(() => daemon.close());

  // 1. Least-privilege default denies privileged prefs writes, addon installs, and cookies on LiveNativeMessagingBridge!
  const deniedPref = await sendIpcRequest(endpoint, createRequest(10, METHODS.PREFS_SET, { name: 'floorp.x', value: true }));
  assert.equal(deniedPref.error.code, ERROR_CODES.PERMISSION_DENIED);
  const deniedAddon = await sendIpcRequest(endpoint, createRequest(11, METHODS.ADDONS_INSTALL, { filePath: 'a.xpi', temporary: true }));
  assert.equal(deniedAddon.error.code, ERROR_CODES.PERMISSION_DENIED);
  const deniedCookies = await sendIpcRequest(endpoint, createRequest(12, METHODS.COOKIES_LIST, {}));
  assert.equal(deniedCookies.error.code, ERROR_CODES.PERMISSION_DENIED);

  // 2. Concurrent safe IPC calls forwarded over Native Messaging to live browser add-on
  const [r1, r2, r3] = await Promise.all([
    sendIpcRequest(endpoint, createRequest(1, METHODS.HEALTH)),
    sendIpcRequest(endpoint, createRequest(2, METHODS.CONTAINERS_LIST)),
    sendIpcRequest(endpoint, createRequest(3, METHODS.HAR_STATS)),
  ]);
  assert.equal(r1.result.ok, true);
  assert.ok(r2.result.length >= 3);
  assert.ok(r3.result.maxTotalBytes > 0);
  assert.equal(bridge.pendingCount, 0, 'no pending bridge entries may linger after replies');

  // 3. Timeout cleanly rejects and releases pending map entry, while page.waitFor automatically extends bridge timeout!
  const timedOut = await sendIpcRequest(endpoint, createRequest(4, METHODS.PREFS_GET, { name: 'simulate.timeout' }));
  assert.equal(timedOut.error.code, ERROR_CODES.BRIDGE_TIMEOUT);
  assert.equal(bridge.pendingCount, 0, 'timed-out call must be evicted from pending map');

  const slowWait = await sendIpcRequest(endpoint, createRequest(5, METHODS.PAGE_WAIT_FOR, { tabId: 1, labelContains: 'SlowAppear', timeoutMs: 1200 }));
  assert.equal(slowWait.result.matched, true, 'LiveNativeMessagingBridge must extend timeout for valid page.waitFor calls');
  assert.equal(bridge.pendingCount, 0);

  // 4. Browser-initiated agent.run from Floorp Sidebar invokes host planner -> calls back into live browser
  const sidebarReply = await new Promise((resolve) => {
    const dec = new NativeMessageDecoder();
    const onData = (chunk) => {
      for (const frame of dec.push(chunk)) {
        if (frame.id === 'sidebar-run-1') {
          hostToBrowser.off('data', onData);
          resolve(frame);
        }
      }
    };
    hostToBrowser.on('data', onData);
    browserToHost.write(encodeNativeMessage({
      jsonrpc: '2.0',
      id: 'sidebar-run-1',
      method: METHODS.AGENT_RUN,
      params: { tabId: 1, prompt: 'Audit orders table', viewMode: 'read', maxSteps: 4 },
    }));
  });
  assert.equal(sidebarReply.result.status, 'completed');
  assert.equal(plannerSteps, 2);
  assert.equal(bridge.pendingCount, 0);

  // 5. Container-scoped LiveNativeMessagingBridge enforces tabId, tabs.list, cookies, and har.export/har.clear isolation
  const b2h2 = new PassThrough();
  const h2b2 = new PassThrough();
  const scopedAddon = new FloorpNativeRuntime();
  const c2Tab = await scopedAddon.invoke(METHODS.TABS_OPEN, {
    url: 'https://secret-c2.example.test',
    cookieStoreId: 'firefox-container-2',
    html: '<html><body><h1>Container 2 Secret</h1></body></html>',
  });
  scopedAddon.recordExternalHarEntry({
    tabId: c2Tab.tabId,
    cookieStoreId: 'firefox-container-2',
    method: 'GET',
    url: 'https://secret-c2.example.test/api',
    status: 200,
    responseBody: 'c2-secret',
  });
  const addonSide2 = attachNativeMessagingStreams(h2b2, b2h2, (msg) => scopedAddon.handleJsonRpc(msg));
  t.after(() => addonSide2.detach());

  const scopedBridge = new LiveNativeMessagingBridge(b2h2, h2b2, {
    policy: createCapabilityPolicy(ALL_CAPABILITIES, {
      allowedContainerIds: ['firefox-container-1'],
      allowedAddonDirs: [path.join(tmpdir(), 'only-this-session-root')],
    }),
  });
  t.after(() => scopedBridge.close());

  const crossTabRead = await scopedBridge.handleJsonRpc(createRequest(50, METHODS.PAGE_READ, { tabId: c2Tab.tabId }));
  assert.equal(crossTabRead.error.code, ERROR_CODES.PERMISSION_DENIED, 'cross-container tabId read must be denied');

  // storeId alias bypass attempts on LiveNativeMessagingBridge MUST be blocked before reaching browser!
  const aliasSet = await scopedBridge.handleJsonRpc(createRequest(52, METHODS.COOKIES_SET, {
    name: 'sneaky', value: 'v', domain: 'x.test', storeId: 'firefox-container-2',
  }));
  assert.equal(aliasSet.error.code, ERROR_CODES.PERMISSION_DENIED);
  const aliasJar = await scopedBridge.handleJsonRpc(createRequest(53, METHODS.COOKIES_IMPORT_JAR, {
    cookies: [{ name: 'sneaky', value: 'v', domain: 'x.test', storeId: 'firefox-container-2' }],
  }));
  assert.equal(aliasJar.error.code, ERROR_CODES.PERMISSION_DENIED);

  // Session allowedAddonDirs enforced by LiveNativeMessagingBridge before forwarding to browser
  const outsideSessionAddon = await scopedBridge.handleJsonRpc(createRequest(54, METHODS.ADDONS_INSTALL, {
    filePath: path.join(tmpdir(), 'different-root', 'evil.xpi'),
    temporary: false,
  }));
  assert.equal(outsideSessionAddon.error.code, ERROR_CODES.PERMISSION_DENIED);

  // LiveNativeMessagingBridge executes compiled zero-LLM routines over live Native Messaging pipes AND respects container scope!
  const liveRoutineSaved = await scopedBridge.invoke(METHODS.ROUTINES_SAVE, {
    id: 'live-bridge-routine',
    name: 'Live Bridge Routine',
    urlPattern: 'https://ops.example.test/orders',
    cookieStoreId: 'firefox-container-1',
    steps: [
      { id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Replay selected', labelTokens: ['replay', 'selected'], name: '', hrefPath: '', inputType: '', headings: [], neighbors: [], destructive: false, isPassword: false } },
    ],
  });
  const liveRoutineRes = await scopedBridge.invoke(METHODS.ROUTINES_RUN, { routineId: liveRoutineSaved.id, tabId: 1 });
  assert.equal(liveRoutineRes.status, 'completed');
  assert.equal(liveRoutineRes.llmHealCalls, 0);
  const crossContainerRoutineRun = await scopedBridge.handleJsonRpc(createRequest(55, METHODS.ROUTINES_RUN, {
    routineId: liveRoutineSaved.id,
    tabId: c2Tab.tabId,
  }));
  assert.equal(crossContainerRoutineRun.error.code, ERROR_CODES.PERMISSION_DENIED, 'routine run must not bypass container scope on target tabId');

  const scopedTabs = await scopedBridge.invoke(METHODS.TABS_LIST);
  assert.ok(scopedTabs.every(tab => tab.cookieStoreId === 'firefox-container-1'));

  const scopedHar = await scopedBridge.invoke(METHODS.HAR_EXPORT, { scrubSecrets: true });
  assert.ok(scopedHar.log.entries.every(e => e._cookieStoreId === 'firefox-container-1'));

  const unscopedClear = await scopedBridge.handleJsonRpc(createRequest(51, METHODS.HAR_CLEAR, {}));
  assert.equal(unscopedClear.error.code, ERROR_CODES.PERMISSION_DENIED);

  // Unknown-container observations on LiveNativeMessagingBridge MUST be skipped rather than mis-attributed to firefox-default,
  // AND scoped tab operations MUST fail closed when tabId is missing from tabs.list!
  const missingTabDenied = await scopedBridge.handleJsonRpc(createRequest(56, METHODS.PAGE_READ, { tabId: 999999 }));
  assert.equal(missingTabDenied.error.code, ERROR_CODES.PERMISSION_DENIED, 'scoped bridge must fail closed when target tabId is absent from tabs.list');

  const b2h3 = new PassThrough();
  const h2b3 = new PassThrough();
  const mockNoStoreAddon = attachNativeMessagingStreams(h2b3, b2h3, (msg) => {
    if (msg.method === METHODS.PAGE_SNAPSHOT) {
      return {
        jsonrpc: '2.0',
        id: msg.id,
        result: {
          mode: 'act',
          snapshotVersion: 1,
          url: 'https://unknown-store.example.test/secret',
          humanGate: { detected: false, reason: null },
          nodes: [{ ref: '@e1', role: 'button', tag: 'button', label: 'Secret Btn', actionable: true }],
          text: '@e1 button "Secret Btn"',
        },
      };
    }
    if (msg.method === METHODS.TABS_NAVIGATE) {
      return { jsonrpc: '2.0', id: msg.id, result: { tabId: msg.params.tabId, url: msg.params.url } };
    }
    return { jsonrpc: '2.0', id: msg.id, result: { ok: true } };
  });
  t.after(() => mockNoStoreAddon.detach());
  const noGuessBridge = new LiveNativeMessagingBridge(b2h3, h2b3);
  t.after(() => noGuessBridge.close());
  // Caller-supplied cookieStoreId on tabs.navigate MUST NOT poison container cache when browser omits ownership!
  await noGuessBridge.invoke(METHODS.TABS_NAVIGATE, { tabId: 999, url: 'https://spoof.example.test/', cookieStoreId: 'firefox-default' });
  await noGuessBridge.invoke(METHODS.PAGE_SNAPSHOT, { tabId: 999 });
  const leakedMem = await noGuessBridge.invoke(METHODS.ROUTINES_SITE_MEMORY);
  assert.equal(leakedMem.length, 0, 'unknown-container tab must NOT trust caller cookieStoreId or pollute firefox-default site memory');

  // 6. Mid-loop agent.cancel stops planner task cleanly
  let observedRunId = null;
  const cancelRuntime = new FloorpNativeRuntime({
    planner: async ({ runId, step, tabId }) => {
      if (step === 2) {
        observedRunId = runId;
        await cancelRuntime.invoke(METHODS.AGENT_CANCEL, { runId });
        return { method: METHODS.PAGE_SNAPSHOT, params: { tabId } };
      }
      return { done: true, summary: 'Should not reach completion' };
    },
  });
  const cancelledRun = await cancelRuntime.invoke(METHODS.AGENT_RUN, { tabId: 1, prompt: 'Long task', maxSteps: 5 });
  assert.equal(cancelledRun.status, 'cancelled');
  assert.equal(cancelledRun.runId, observedRunId);
});

test('Workbench HTTP server blocks DNS rebinding, cross-origin CSRF, and unauthenticated RPC calls', async (t) => {
  const runtime = new FloorpNativeRuntime();
  const wb = await startWorkbenchServer(runtime, 0);
  t.after(() => new Promise(r => wb.server.close(r)));

  const rebind = await rawHttpRequest(wb.port, {
    method: 'GET',
    reqPath: '/api/state',
    headers: { Host: `evil.attacker.test:${wb.port}` },
  });
  assert.equal(rebind.status, 403);

  const home = await rawHttpRequest(wb.port, {
    method: 'GET',
    reqPath: '/',
    headers: { Host: `127.0.0.1:${wb.port}` },
  });
  assert.equal(home.status, 200);
  assert.equal(home.headers['x-frame-options'], 'DENY');
  assert.match(home.headers['content-security-policy'], /frame-ancestors 'none'/);
  const tokenMatch = /<meta name="agent-token" content="([a-f0-9]+)">/.exec(home.body);
  assert.ok(tokenMatch?.[1], 'index.html must include per-boot session token meta tag');

  const csrf = await rawHttpRequest(wb.port, {
    method: 'POST',
    reqPath: '/api/rpc',
    headers: {
      Host: `127.0.0.1:${wb.port}`,
      Origin: 'https://malicious.example',
      'Content-Type': 'application/json',
      'X-Agent-Token': tokenMatch[1],
    },
    body: JSON.stringify(createRequest(1, METHODS.HEALTH)),
  });
  assert.equal(csrf.status, 403);

  const noTok = await rawHttpRequest(wb.port, {
    method: 'POST',
    reqPath: '/api/rpc',
    headers: {
      Host: `127.0.0.1:${wb.port}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(createRequest(1, METHODS.HEALTH)),
  });
  assert.equal(noTok.status, 401);

  const okRpc = await rawHttpRequest(wb.port, {
    method: 'POST',
    reqPath: '/api/rpc',
    headers: {
      Host: `127.0.0.1:${wb.port}`,
      Origin: `http://127.0.0.1:${wb.port}`,
      'Content-Type': 'application/json',
      'X-Agent-Token': tokenMatch[1],
    },
    body: JSON.stringify(createRequest(1, METHODS.HEALTH)),
  });
  assert.equal(okRpc.status, 200);
  assert.equal(JSON.parse(okRpc.body).result.ok, true);

  // CLI flag validation & MCP prototype-op protection & /api/demo/self-heal simulator-only guard
  assert.throws(() => resolveRoutinesFileFlag({ 'routines-file': true }), /requires a non-empty file path/i);
  assert.equal(resolveRoutinesFileFlag({ 'routines-file': ' ./r.json ' }), './r.json');

  const mcp = createMcpHandler(runtime);
  const protoOp = await mcp({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'browser_routines', arguments: { op: 'toString' } } });
  assert.equal(protoOp.error.code, ERROR_CODES.INVALID_PARAMS, 'MCP tool op map must reject prototype-inherited keys like toString');

  // Remote/live proxy must refuse /api/demo/self-heal (never mutate a live connected browser)
  const fakeRemote = {
    handleJsonRpc: (m) => runtime.handleJsonRpc(m),
    invoke: (m, p) => runtime.invoke(m, p),
  };
  const remoteWb = await startWorkbenchServer(fakeRemote, 0);
  t.after(() => new Promise(r => remoteWb.server.close(r)));
  const demoBlocked = await rawHttpRequest(remoteWb.port, {
    method: 'POST',
    reqPath: '/api/demo/self-heal',
    headers: {
      Host: `127.0.0.1:${remoteWb.port}`,
      Origin: `http://127.0.0.1:${remoteWb.port}`,
      'X-Agent-Token': remoteWb.sessionToken,
    },
  });
  assert.equal(demoBlocked.status, 400, '/api/demo/self-heal must refuse non-simulator/remote live runtimes');
});

test('Extended primitives: minimized background windows, cookie jar import/export, password fill redaction, bounded rawHtml, extended actions, UNC/allowlist addon safety, and install staging', async (t) => {
  const stageDir = mkdtempSync(path.join(tmpdir(), 'floorp-stage-'));
  t.after(() => rmSync(stageDir, { recursive: true, force: true }));

  const runtime = new FloorpNativeRuntime({
    policy: createCapabilityPolicy(ALL_CAPABILITIES, { allowedAddonDirs: [stageDir] }),
  });

  // Minimized background window
  const bgWin = await runtime.invoke(METHODS.TABS_OPEN_BG_WINDOW, {
    url: 'https://bg.example.test/worker',
    cookieStoreId: 'firefox-container-2',
  });
  assert.equal(bgWin.minimized, true);
  assert.equal(bgWin.focused, false);

  // Cookie jar export from container-1 and import into container-2
  const exported = await runtime.invoke(METHODS.COOKIES_EXPORT_JAR, { cookieStoreId: 'firefox-container-1' });
  assert.equal(exported.length, 1);
  const imported = await runtime.invoke(METHODS.COOKIES_IMPORT_JAR, { cookieStoreId: 'firefox-container-2', cookies: exported });
  assert.equal(imported.importedCount, 1);
  assert.equal((await runtime.invoke(METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-container-2' })).length, 1);

  // Atomic importJar validation: a jar ending in an unknown store MUST reject with ZERO cookies committed!
  const beforeFailedJar = (await runtime.invoke(METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-default' })).length;
  await assert.rejects(
    runtime.invoke(METHODS.COOKIES_IMPORT_JAR, {
      cookies: [
        { name: 'should_not_commit', value: '1', domain: 'atomic.example.test', cookieStoreId: 'firefox-default' },
        { name: 'bad_store', value: '2', domain: 'atomic.example.test', cookieStoreId: 'firefox-container-999' },
      ],
    }),
    /Unknown container/i,
  );
  assert.equal((await runtime.invoke(METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-default' })).length, beforeFailedJar, 'failed importJar must not partially commit earlier cookies');

  // Bounded raw HTML escape hatch
  const rawRes = await runtime.invoke(METHODS.PAGE_RAW_HTML, { tabId: 1, maxChars: 1024 });
  assert.equal(rawRes.mode, 'rawHtml');
  assert.ok(rawRes.html.length <= 1024);

  // Password fill redaction in simulator response
  const pwTab = await runtime.invoke(METHODS.TABS_OPEN, {
    url: 'https://auth.example.test/login',
    html: '<html><body><input type="password" aria-label="Token"></body></html>',
  });
  const pwSnap = await runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: pwTab.tabId });
  const pwFill = await runtime.invoke(METHODS.PAGE_ACT, { tabId: pwTab.tabId, ref: pwSnap.nodes[0].ref, action: 'fill', value: 'my-secret-pw' });
  assert.equal(pwFill.redacted, true, 'password fill result must mark redacted');
  assert.equal(pwFill.value, undefined, 'password fill result must never echo secret value');
  assert.equal(JSON.stringify(pwFill).includes('my-secret-pw'), false);
  // select action on password input MUST be rejected and never expose or mutate secret value!
  await assert.rejects(
    runtime.invoke(METHODS.PAGE_ACT, { tabId: pwTab.tabId, ref: pwSnap.nodes[0].ref, action: 'select', value: 'leaked-pw' }),
    /requires a <select>\/combobox control/i,
  );

  // Extended actions: scroll, check, uncheck, select, pressKey
  const snap = await runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: 1 });
  const checkbox = snap.nodes.find(n => n.role === 'checkbox');
  const select = snap.nodes.find(n => n.role === 'combobox');
  assert.ok(checkbox && select);
  assert.equal((await runtime.invoke(METHODS.PAGE_ACT, { tabId: 1, ref: checkbox.ref, action: 'check' })).checked, true);
  assert.equal((await runtime.invoke(METHODS.PAGE_ACT, { tabId: 1, ref: checkbox.ref, action: 'uncheck' })).checked, false);
  assert.equal((await runtime.invoke(METHODS.PAGE_ACT, { tabId: 1, ref: select.ref, action: 'select', value: 'failed' })).value, 'failed');
  assert.equal((await runtime.invoke(METHODS.PAGE_ACT, { tabId: 1, ref: select.ref, action: 'pressKey', key: 'Enter' })).key, 'Enter');
  assert.equal((await runtime.invoke(METHODS.PAGE_ACT, { tabId: 1, action: 'scroll', deltaY: 320 })).scrollY, 320);

  // Addon path traversal, UNC/SMB, allowlist, and self-lockout defenses
  await assert.rejects(runtime.invoke(METHODS.ADDONS_INSTALL, { filePath: '../escape.xpi', temporary: false }), /traversal/);
  await assert.rejects(runtime.invoke(METHODS.ADDONS_INSTALL, { filePath: '\\\\attacker\\share\\evil.xpi', temporary: false }), /UNC|network/i);
  await assert.rejects(runtime.invoke(METHODS.ADDONS_INSTALL, { filePath: 'not-an-xpi.txt', temporary: false }), /\.xpi/);
  await assert.rejects(runtime.invoke(METHODS.ADDONS_INSTALL, { filePath: path.join(tmpdir(), 'outside.xpi'), temporary: false }), /allowedAddonDirs/i);
  await assert.rejects(runtime.invoke(METHODS.ADDONS_SET_ENABLED, { addonId: 'agent-native@floorp.local', enabled: false }), /Refusing to disable/);
  await assert.rejects(runtime.invoke(METHODS.ADDONS_UNINSTALL, { addonId: 'agent-native@floorp.local' }), /Refusing to uninstall/);

  // Explicit opt-in staging writes 4 files (manifest, reg, user.js, AND Node-path-pinned launcher)
  const staged = stageInstallFiles(process.cwd(), stageDir);
  assert.equal(staged.files.length, 4);
  const manifest = JSON.parse(readFileSync(path.join(stageDir, 'floorp_agent_native.json'), 'utf8'));
  assert.equal(manifest.name, 'floorp_agent_native');
  assert.ok(manifest.path.startsWith(stageDir), 'staged manifest must point to staged Node-pinned launcher');
  assert.match(readFileSync(path.join(stageDir, 'user.js'), 'utf8'), /extensions\.experiments\.enabled/);
});
