import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy } from '../../protocol/capabilities.mjs';
import { ERROR_CODES, METHODS } from '../../protocol/schema.mjs';
import {
  createSemanticAnchor,
  generalizeUrlPattern,
  matchUrlPattern,
  resolveSemanticAnchor,
} from '../../routines/anchor.mjs';
import { BoundedSiteMemory } from '../../routines/site-memory.mjs';
import { BoundedRoutineStore } from '../../routines/store.mjs';
import { buildAriaSnapshot } from '../../snapshot-engine/aria-tree.mjs';

test('Semantic anchor self-healing enforces confidence, ambiguity margin, destructive guard, password boundary, and ReDoS-free URL patterns', () => {
  assert.equal(generalizeUrlPattern('https://ops.example.test/orders/9041'), 'https://ops.example.test/orders/*');
  assert.equal(matchUrlPattern('https://ops.example.test/orders/*', 'https://ops.example.test/orders/9999?tab=1'), true);
  assert.equal(matchUrlPattern('https://ops.example.test/orders/*', 'https://ops.example.test/admin/orders/9999'), false);

  const origHtml = `<html><body><main><h1>Orders</h1>
    <input type="search" name="q" aria-label="Filter orders">
    <button aria-label="Replay selected">Replay selected</button>
    <button aria-label="Delete archive">Delete archive</button>
  </main></body></html>`;
  const origSnap = buildAriaSnapshot(origHtml, { url: 'https://ops.example.test/orders' });
  const replayAnchor = createSemanticAnchor(origSnap.nodes.find(n => n.label === 'Replay selected'), origSnap);
  const deleteAnchor = createSemanticAnchor(origSnap.nodes.find(n => n.label === 'Delete archive'), origSnap);

  // Mutated page: banner shifts every @eN index + button label tweaked -> Tier 1 self-heals unambiguously!
  const mutatedHtml = `<html><body>
    <button aria-label="Dismiss promo">Dismiss promo</button>
    <main><h1>Orders</h1>
      <input type="search" name="q" aria-label="Filter orders">
      <button aria-label="Retry selected webhooks">Retry selected webhooks</button>
    </main></body></html>`;
  const mutatedSnap = buildAriaSnapshot(mutatedHtml, { url: 'https://ops.example.test/orders' });
  const healed = resolveSemanticAnchor(replayAnchor, mutatedSnap);
  assert.equal(healed.status, 'healed');
  assert.equal(healed.tier, 1);
  assert.equal(healed.node.label, 'Retry selected webhooks');
  assert.ok(healed.confidence >= 0.68);
  assert.ok(healed.margin >= 0.12);

  // Ambiguity margin guard: two equally strong high-confidence buttons -> MUST refuse to guess!
  const ambigHtml = `<html><body><main><h1>Orders</h1>
    <button aria-label="Replay selected A">Replay selected A</button>
    <button aria-label="Replay selected B">Replay selected B</button>
  </main></body></html>`;
  const ambigSnap = buildAriaSnapshot(ambigHtml);
  const ambigRes = resolveSemanticAnchor(replayAnchor, ambigSnap);
  assert.equal(ambigRes.status, 'ambiguous');
  assert.equal(ambigRes.candidates.length, 2);

  // Destructive-action guard: refuses heuristic self-heal on destructive controls unless opted in!
  const destMutatedHtml = `<html><body><main><h1>Orders</h1>
    <input type="search" name="q" aria-label="Filter orders">
    <button aria-label="Purge archive permanently">Purge archive permanently</button>
  </main></body></html>`;
  const destSnap = buildAriaSnapshot(destMutatedHtml);
  const blocked = resolveSemanticAnchor(deleteAnchor, destSnap);
  assert.equal(blocked.status, 'destructive_blocked');
  const optedIn = resolveSemanticAnchor(deleteAnchor, destSnap, { allowHealDestructive: true, minConfidence: 0.5 });
  assert.equal(optedIn.status, 'healed');

  // Password boundary guard: never heals a non-password textbox onto <input type="password">
  const searchAnchor = createSemanticAnchor(origSnap.nodes.find(n => n.name === 'q'), origSnap);
  const pwSnap = buildAriaSnapshot('<html><body><input type="password" name="q" aria-label="Filter orders"></body></html>');
  assert.equal(resolveSemanticAnchor(searchAnchor, pwSnap).status, 'not_found');
});

test('Recording scrubs password inputs, pattern miner auto-parameterizes repeated workflows, and store persists + rolls back safely', async (t) => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), 'floorp-routines-'));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));
  const routinesFile = path.join(tmpDir, 'routines.json');

  const runtime = new FloorpNativeRuntime({ routinesFile });

  // 1. Explicit recording scrubs password values completely
  const loginTab = await runtime.invoke(METHODS.TABS_OPEN, {
    url: 'https://portal.example.test/signin',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><main><h1>Sign in</h1><input type="password" name="pw" aria-label="Passphrase"><button aria-label="Continue">Continue</button></main></body></html>',
  });
  await runtime.invoke(METHODS.ROUTINES_RECORD_START, { id: 'login-flow', name: 'Login Flow', tabId: loginTab.tabId, cookieStoreId: 'firefox-container-1' });
  const loginSnap = await runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: loginTab.tabId });
  await runtime.invoke(METHODS.PAGE_ACT, { tabId: loginTab.tabId, ref: loginSnap.nodes[0].ref, action: 'fill', value: 'TOP-SECRET-999' });
  await runtime.invoke(METHODS.PAGE_ACT, { tabId: loginTab.tabId, ref: loginSnap.nodes[1].ref, action: 'click' });
  const stopped = await runtime.invoke(METHODS.ROUTINES_RECORD_STOP, { autoSave: true });
  assert.equal(stopped.recording, false);
  assert.equal(stopped.saved.steps.length, 2);
  assert.equal(stopped.saved.steps[0].valueParam, 'secret');
  assert.equal(JSON.stringify(stopped.saved).includes('TOP-SECRET-999'), false, 'password secret must never persist into routine');

  // Verify disk persistence round-trip
  const reloadedStore = new BoundedRoutineStore({ filePath: routinesFile });
  assert.ok(reloadedStore.get('login-flow'), 'routines must persist cleanly when explicit routinesFile is provided');
  assert.equal(JSON.stringify(reloadedStore.get('login-flow')).includes('TOP-SECRET-999'), false);

  // 2. Repeated-workflow passive pattern mining auto-detects and parameterizes varying inputs
  const orderHtml = '<html><body><main><h1>Order</h1><input type="search" name="q" aria-label="Search trace"><button aria-label="Run audit">Run audit</button></main></body></html>';
  for (const [orderId, queryVal] of [['101', 'ORD-101'], ['102', 'ORD-102']]) {
    const tab = await runtime.invoke(METHODS.TABS_OPEN, {
      url: `https://audit.example.test/orders/${orderId}`,
      cookieStoreId: 'firefox-container-1',
      html: orderHtml,
    });
    const snap = await runtime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: tab.tabId });
    await runtime.invoke(METHODS.PAGE_ACT, { tabId: tab.tabId, ref: snap.nodes[0].ref, action: 'fill', value: queryVal });
    await runtime.invoke(METHODS.PAGE_ACT, { tabId: tab.tabId, ref: snap.nodes[1].ref, action: 'click' });
    await runtime.invoke(METHODS.TABS_CLOSE, { tabId: tab.tabId });
  }
  const suggestions = await runtime.invoke(METHODS.ROUTINES_SUGGEST, { minOccurrences: 2 });
  const auditSug = suggestions.find(s => s.urlPattern === 'https://audit.example.test/orders/*');
  assert.ok(auditSug, 'pattern miner must detect repeated 2-step workflow across generalized numeric URLs');
  assert.equal(auditSug.occurrences, 2);
  assert.ok(auditSug.parameterizedArgs.includes('q'), 'varying search input must be auto-parameterized');

  // Save the auto-suggested routine and execute it with a NEW argument at 0 LLM calls!
  const compiled = await runtime.invoke(METHODS.ROUTINES_SAVE, { routine: auditSug.proposedRoutine });
  const replayTab = await runtime.invoke(METHODS.TABS_OPEN, {
    url: 'https://audit.example.test/orders/305',
    cookieStoreId: 'firefox-container-1',
    html: orderHtml,
  });
  const replay = await runtime.invoke(METHODS.ROUTINES_RUN, {
    routineId: compiled.id,
    tabId: replayTab.tabId,
    args: { q: 'ORD-305' },
  });
  assert.equal(replay.status, 'completed');
  assert.equal(replay.llmHealCalls, 0);
  assert.ok(replay.tokensSavedEstimate > 0);
});

test('Zero-LLM replay auto-patches Tier-1 & Tier-2 heals, rolls back revisions, pauses/resumes human gates, and enforces page.waitFor & site memory bounds', async () => {
  let tier2Calls = 0;
  const runtime = new FloorpNativeRuntime({
    healer: async ({ snapshot }) => {
      tier2Calls++;
      const btn = snapshot.nodes.find(n => n.role === 'button');
      return btn ? { ref: btn.ref, confidence: 0.92 } : null;
    },
  });

  // 1. Tier-1 self-heal on mutated Ops Portal -> auto-patches v1 -> v2 -> next run hits Tier 0 -> rollback restores v1!
  const mutatedTab = await runtime.invoke(METHODS.TABS_OPEN, {
    url: 'https://ops.example.test/orders',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><button aria-label="Dismiss banner">Dismiss banner</button><main><h1>Pending Orders</h1><select name="status" aria-label="Webhook status"><option value="all">All</option><option value="failed">Failed</option></select><input type="checkbox" name="dryrun" aria-label="Dry run mode"><button aria-label="Retry selected webhooks">Retry selected webhooks</button></main></body></html>',
  });
  const firstHeal = await runtime.invoke(METHODS.ROUTINES_RUN, {
    routineId: 'replay-failed-webhooks',
    tabId: mutatedTab.tabId,
    args: { status: 'failed' },
  });
  assert.equal(firstHeal.status, 'completed');
  assert.equal(firstHeal.llmHealCalls, 0);
  assert.ok(firstHeal.healsApplied.length >= 1);
  const patchedVersion = firstHeal.routineVersion;
  assert.ok(patchedVersion > 1);

  // Second run on same v2 page MUST hit Tier 0 with ZERO heals needed!
  const secondRun = await runtime.invoke(METHODS.ROUTINES_RUN, {
    routineId: 'replay-failed-webhooks',
    tabId: mutatedTab.tabId,
    args: { status: 'failed' },
  });
  assert.equal(secondRun.healsApplied.length, 0);

  // Rollback cleanly restores original v1 steps
  const rolled = await runtime.invoke(METHODS.ROUTINES_ROLLBACK, { routineId: 'replay-failed-webhooks', version: 1 });
  assert.equal(rolled.steps[2].anchor.label, 'Replay selected');

  // 2. Tier-2 pluggable single-step LLM repair when label changes completely
  const custom = await runtime.invoke(METHODS.ROUTINES_SAVE, {
    id: 'tier2-demo',
    name: 'Tier 2 Demo',
    urlPattern: 'https://custom.example.test/go',
    steps: [
      { id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Synchronize Ledger', labelTokens: ['synchronize', 'ledger'], name: '', hrefPath: '', inputType: '', headings: [], neighbors: [], destructive: false, isPassword: false } },
    ],
  });
  const weirdTab = await runtime.invoke(METHODS.TABS_OPEN, {
    url: 'https://custom.example.test/go',
    html: '<html><body><main><button aria-label="Go Now">Go Now</button></main></body></html>',
  });
  const t2Run = await runtime.invoke(METHODS.ROUTINES_RUN, { routineId: custom.id, tabId: weirdTab.tabId });
  assert.equal(t2Run.status, 'completed');
  assert.equal(tier2Calls, 1);
  assert.equal(t2Run.healsApplied[0].tier, 2);

  // 3. Human-gate pause + resumable checkpoint (routines.resume)
  const gatedTab = await runtime.invoke(METHODS.TABS_OPEN, {
    url: 'https://custom.example.test/go',
    html: '<html><body><h1>Verify you are human</h1><div class="cf-turnstile"></div></body></html>',
  });
  const paused = await runtime.invoke(METHODS.ROUTINES_RUN, { routineId: custom.id, tabId: gatedTab.tabId });
  assert.equal(paused.status, 'awaiting_human');
  assert.equal(paused.handoffTriggered, true);
  assert.equal(paused.pausedAtStep, 1);

  // Simulate user completing the gate manually -> resume finishes the exact paused step!
  await runtime.invoke(METHODS.TABS_NAVIGATE, {
    tabId: gatedTab.tabId,
    url: 'https://custom.example.test/go',
    html: '<html><body><main><button aria-label="Go Now">Go Now</button></main></body></html>',
  });
  const resumed = await runtime.invoke(METHODS.ROUTINES_RESUME, { runId: paused.runId });
  assert.equal(resumed.status, 'completed');

  // 4. Event-driven page.waitFor matches immediately AND fails with WAIT_TIMEOUT when unmet
  const waitOk = await runtime.invoke(METHODS.PAGE_WAIT_FOR, { tabId: gatedTab.tabId, role: 'button', labelContains: 'Go Now', timeoutMs: 200 });
  assert.equal(waitOk.matched, true);
  await assert.rejects(
    runtime.invoke(METHODS.PAGE_WAIT_FOR, { tabId: gatedTab.tabId, textContains: 'NeverAppearsXYZ', timeoutMs: 60 }),
    (err) => err.rpcCode === ERROR_CODES.WAIT_TIMEOUT,
  );

  // 5. BoundedSiteMemory strictly respects LRU maxOrigins cap
  const siteMem = new BoundedSiteMemory({ maxOrigins: 4 });
  for (let i = 0; i < 10; i++) {
    siteMem.observePage({ url: `https://site-${i}.example.test/home`, viewMode: 'read', humanGate: { detected: i === 9 } });
  }
  assert.equal(siteMem.stats().trackedOrigins, 4);
  const queried = siteMem.query('site-9.example.test');
  assert.equal(queried.length, 1);
  assert.equal(queried[0].knownGatePatterns.length, 1);

  // 6. Container-scoped runtime rejects cross-container routine access
  const scopedRuntime = new FloorpNativeRuntime({
    policy: createCapabilityPolicy(ALL_CAPABILITIES, { allowedContainerIds: ['firefox-container-2'] }),
  });
  assert.equal((await scopedRuntime.invoke(METHODS.ROUTINES_LIST)).length, 0, 'container-1 routine must not appear in container-2 list');
  await assert.rejects(
    scopedRuntime.invoke(METHODS.ROUTINES_RUN, { routineId: 'replay-failed-webhooks' }),
    (err) => err.rpcCode === ERROR_CODES.PERMISSION_DENIED,
  );
});
