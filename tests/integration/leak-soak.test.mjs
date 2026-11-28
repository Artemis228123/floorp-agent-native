import assert from 'node:assert/strict';
import { test } from 'node:test';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { defaultIpcEndpoint, sendIpcRequest, startIpcDaemon } from '../../host/ipc-server.mjs';
import { createRequest, METHODS } from '../../protocol/schema.mjs';

test('1,500-cycle soak preserves zero ref leaks, strict HAR byte ceilings, tab hibernation budget, and zero dangling IPC sockets', async (t) => {
  const HAR_CAP_BYTES = 128 * 1024;
  const runtime = new FloorpNativeRuntime({
    seedDemo: false,
    maxActiveTabs: 6,
    maxAgentHistory: 25,
    harOptions: { maxEntries: 64, maxTotalBytes: HAR_CAP_BYTES, maxBodyBytesPerEntry: 2048 },
  });

  // Stress tab memory budgeter: open 20 tabs without closing -> at most 6 loaded simultaneously
  const openedIds = [];
  for (let i = 0; i < 20; i++) {
    const tab = await runtime.invoke(METHODS.TABS_OPEN, {
      url: `https://budget.example.test/${i}`,
      html: `<html><head><title>T${i}</title></head><body><button>B${i}</button></body></html>`,
    });
    openedIds.push(tab.tabId);
  }
  const budgetStats = await runtime.invoke(METHODS.MEMORY_STATS);
  assert.equal(budgetStats.tabsTotal, 20);
  assert.equal(budgetStats.tabsTotal - budgetStats.tabsDiscarded, 6, 'at most maxActiveTabs may remain loaded');
  for (const id of openedIds) {
    await runtime.invoke(METHODS.TABS_CLOSE, { tabId: id });
  }

  // Stress 1,500 open -> snapshot -> diff -> navigate -> HAR -> close cycles
  for (let i = 0; i < 1500; i++) {
    const html = `<html><head><title>Soak ${i}</title><style>${'.a{color:red}'.repeat(20)}</style></head><body><main><h1>Soak ${i}</h1><button>Go ${i}</button></main></body></html>`;
    const tab = await runtime.invoke(METHODS.TABS_OPEN, { url: `https://soak.example.test/${i}`, html });
    await runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: tab.tabId });
    await runtime.invoke(METHODS.PAGE_DIFF, { tabId: tab.tabId, htmlOverride: html.replace('Go', 'Done') });
    await runtime.invoke(METHODS.TABS_NAVIGATE, { tabId: tab.tabId, url: `https://soak.example.test/${i}/2`, html });
    if (i % 50 === 0) {
      await runtime.invoke(METHODS.AGENT_RUN, { tabId: tab.tabId, prompt: 'Check HAR status', viewMode: 'read' });
    }
    await runtime.invoke(METHODS.TABS_CLOSE, { tabId: tab.tabId });
  }

  const finalStats = await runtime.invoke(METHODS.MEMORY_STATS);
  assert.equal(finalStats.tabsTotal, 0);
  assert.equal(finalStats.cachedSnapshots, 0);
  assert.equal(finalStats.activeRefCount, 0);
  assert.ok(finalStats.har.currentEntries <= 64);
  assert.ok(finalStats.har.currentBytes <= HAR_CAP_BYTES);
  assert.ok(finalStats.har.evictedTotal >= 1400);
  assert.ok(finalStats.agentRunner.trackedRuns <= 25, 'agent runner history must stay strictly bounded');

  // Verify 50 rapid IPC connect/request/disconnect cycles leave 0 open sockets
  const endpoint = defaultIpcEndpoint(`soak-${process.pid}-${Date.now()}`);
  const daemon = await startIpcDaemon(runtime, { endpoint });
  t.after(() => daemon.close());
  for (let i = 0; i < 50; i++) {
    const res = await sendIpcRequest(endpoint, createRequest(i, METHODS.HEALTH));
    assert.equal(res.result.ok, true);
  }
  await new Promise(r => setTimeout(r, 30));
  assert.equal(daemon.getActiveClientCount(), 0);
});
