import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy } from '../../protocol/capabilities.mjs';
import { ERROR_CODES, METHODS } from '../../protocol/schema.mjs';
import {
  createSemanticAnchor,
  extractOrigin,
  generalizeUrlPattern,
  matchUrlPattern,
  resolveSemanticAnchor,
  sanitizeUrlForDiagnostics,
  sanitizeUrlForStorage,
  sanitizeUrlPattern,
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

  // 6. Container-scoped runtime rejects cross-container routine access, ID-collision overwrites, wildcard saves, and site-memory leaks
  const scopedRuntime = new FloorpNativeRuntime({
    policy: createCapabilityPolicy(ALL_CAPABILITIES, { allowedContainerIds: ['firefox-container-2'] }),
  });
  assert.equal((await scopedRuntime.invoke(METHODS.ROUTINES_LIST)).length, 0, 'container-1 routine must not appear in container-2 list');
  assert.equal((await scopedRuntime.invoke(METHODS.ROUTINES_SITE_MEMORY)).length, 0, 'container-1 site memory must not leak into container-2 query');
  await assert.rejects(
    scopedRuntime.invoke(METHODS.ROUTINES_RUN, { routineId: 'replay-failed-webhooks' }),
    (err) => err.rpcCode === ERROR_CODES.PERMISSION_DENIED,
  );
  // Cross-container ID-collision overwrite MUST be rejected before mutating or disclosing container-1 revisions!
  await assert.rejects(
    scopedRuntime.invoke(METHODS.ROUTINES_SAVE, {
      id: 'replay-failed-webhooks',
      name: 'Hijack Attempt',
      cookieStoreId: 'firefox-container-2',
      steps: [{ id: 's1', kind: 'navigate', url: 'https://evil.example.test' }],
    }),
    (err) => err.rpcCode === ERROR_CODES.PERMISSION_DENIED,
  );
  // Wildcard cookieStoreId: null save MUST be rejected in container-scoped session!
  await assert.rejects(
    scopedRuntime.invoke(METHODS.ROUTINES_SAVE, {
      id: 'wildcard-attempt',
      name: 'Wildcard',
      cookieStoreId: null,
      steps: [{ id: 's1', kind: 'navigate', url: 'https://ops.example.test' }],
    }),
    (err) => err.rpcCode === ERROR_CODES.PERMISSION_DENIED,
  );
});

test('Phase 3 security & reliability hardening: origin binding, Tier-2 validation, interactive pauseForHeal, transactional patches, persistence conflicts, and tab-partitioned mining', async (t) => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), 'floorp-routines-hardening-'));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));
  const routinesFile = path.join(tmpDir, 'hardened.json');

  // 1. Anchor guards: empty-label Tier-0 refusal, duplicate exact match ambiguity, input-tag role mismatch, destructive:false bypass blocked, prototype keys blocked
  const emptyAnchor = { role: 'button', tag: 'button', label: '', labelTokens: [], name: '', hrefPath: '', inputType: '', headings: [], neighbors: [], destructive: false, isPassword: false };
  const btnSnap = buildAriaSnapshot('<html><body><button>Launch</button></body></html>');
  assert.notEqual(resolveSemanticAnchor(emptyAnchor, btnSnap).status, 'exact', 'Tier-0 exact match must require identifying evidence beyond bare role');

  const dupExactSnap = buildAriaSnapshot('<html><body><button aria-label="Apply">Apply</button><button aria-label="Apply">Apply</button></body></html>');
  const applyAnchor = { ...emptyAnchor, label: 'Apply', labelTokens: ['apply'] };
  assert.equal(resolveSemanticAnchor(applyAnchor, dupExactSnap).status, 'ambiguous', 'multiple exact matches must return ambiguous immediately');

  const dupDeleteSnap = buildAriaSnapshot('<html><body><button aria-label="Delete row">Delete row</button><button aria-label="Delete row">Delete row</button></body></html>');
  const delAnchor = { ...emptyAnchor, label: 'Delete row', labelTokens: ['delete', 'row'], destructive: true };
  assert.equal(resolveSemanticAnchor(delAnchor, dupDeleteSnap).status, 'destructive_blocked', 'multiple exact destructive matches must be destructive_blocked');
  assert.equal(resolveSemanticAnchor(delAnchor, dupDeleteSnap, { allowHealDestructive: 'false' }).status, 'destructive_blocked', 'string "false" must NEVER grant allowHealDestructive');

  // Same HTML tag <input> with different roles (textbox vs button/submit) MUST NOT match!
  const textAnchor = { role: 'textbox', tag: 'input', label: 'Submit note', labelTokens: ['submit', 'note'], name: 'note', hrefPath: '', inputType: 'text', headings: [], neighbors: [], destructive: false, isPassword: false };
  const submitSnap = buildAriaSnapshot('<html><body><input type="submit" name="note" value="Submit note" aria-label="Submit note"></body></html>');
  assert.equal(resolveSemanticAnchor(textAnchor, submitSnap).status, 'not_found', 'input[type=text] must NEVER heal onto input[type=submit]');

  // Store rejects destructive:false override on destructive labels, prototype keys, and printable password pressKey
  const storeA = new BoundedRoutineStore({ filePath: routinesFile });
  const savedDel = storeA.save({
    id: 'del-check',
    name: 'Del Check',
    steps: [{ id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Delete archive', destructive: false } }],
  });
  assert.equal(savedDel.steps[0].anchor.destructive, true, 'caller destructive:false must never clear destructive flag on destructive label');
  assert.throws(() => storeA.save({
    id: 'proto-check',
    steps: [{ id: 's1', kind: 'act', action: 'fill', valueParam: '__proto__', anchor: { role: 'textbox', label: 'Query' } }],
  }), /Invalid valueParam/);
  assert.throws(() => storeA.save({
    id: 'pw-key-check',
    steps: [{ id: 's1', kind: 'act', action: 'pressKey', key: 's', anchor: { role: 'textbox', label: 'Pass', isPassword: true } }],
  }), /Refusing to persist printable key on password/);

  // 2. Disk persistence preserves version, revisions, stats, AND rejects concurrent writer generation conflict!
  storeA.save({ ...savedDel, name: 'Del Check v2' }, { reason: 'rename-v2' });
  storeA.recordRunTelemetry('del-check', { succeeded: true, heals: 1, tokensSaved: 900, llmTurnsAvoided: 2 });
  const storeB = new BoundedRoutineStore({ filePath: routinesFile });
  const reloaded = storeB.get('del-check');
  assert.equal(reloaded.version, 2);
  assert.equal(reloaded.revisions.length, 1);
  assert.equal(reloaded.stats.tokensSavedTotal, 900);

  // Advance storeA on disk; stale storeB MUST fail loudly on generation conflict and roll back in-memory state!
  storeA.save({ ...savedDel, name: 'Del Check v3' }, { reason: 'concurrent-writer-a' });
  assert.throws(
    () => storeB.save({ ...reloaded, name: 'Stale Writer B' }),
    /generation conflict/i,
  );
  assert.equal(storeB.get('del-check').name, 'Del Check v2', 'failed persist must roll back in-memory mutation');

  // 3. Origin binding blocks cross-origin credential injection before resolving or filling password!
  const runtime = new FloorpNativeRuntime({ seedDemo: false });
  await runtime.invoke(METHODS.ROUTINES_SAVE, {
    id: 'origin-bound-login',
    name: 'Origin Bound Login',
    urlPattern: 'https://trusted.example.test/login',
    cookieStoreId: 'firefox-container-1',
    steps: [
      { id: 's1', kind: 'act', action: 'fill', valueParam: 'secret', anchor: { role: 'textbox', tag: 'input', label: 'Passphrase', labelTokens: ['passphrase'], name: 'pw', inputType: 'password', isPassword: true } },
    ],
  });
  const phishTab = await runtime.invoke(METHODS.TABS_OPEN, {
    url: 'https://phishing.evil.test/login',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><input type="password" name="pw" aria-label="Passphrase"></body></html>',
  });
  await assert.rejects(
    runtime.invoke(METHODS.ROUTINES_RUN, { routineId: 'origin-bound-login', tabId: phishTab.tabId, args: { secret: 'MY-REAL-SECRET' } }),
    (err) => err.rpcCode === ERROR_CODES.ROUTINE_STEP_FAILED && /Origin mismatch/i.test(err.message),
  );

  // 4. Tier-2 JS healer & interactive MCP/CLI pauseForHeal enforce password & role compatibility!
  let badHealerMode = 'plain-textbox';
  const healerRuntime = new FloorpNativeRuntime({
    seedDemo: false,
    healer: async ({ snapshot }) => {
      if (badHealerMode === 'plain-textbox') {
        const plain = snapshot.nodes.find(n => !n.redacted && n.role === 'textbox');
        return plain ? { ref: plain.ref, confidence: 0.99 } : null;
      }
      const btn = snapshot.nodes.find(n => n.role === 'button');
      return btn ? { ref: btn.ref, confidence: 0.99 } : null;
    },
  });
  await healerRuntime.invoke(METHODS.ROUTINES_SAVE, {
    id: 'pw-heal-guard',
    name: 'PW Heal Guard',
    urlPattern: 'https://vault.example.test/auth',
    steps: [
      { id: 's1', kind: 'act', action: 'fill', valueParam: 'secret', anchor: { role: 'textbox', tag: 'input', label: 'Master Key', labelTokens: ['master', 'key'], name: 'mk', inputType: 'password', isPassword: true } },
    ],
  });
  const vaultTab = await healerRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://vault.example.test/auth',
    html: '<html><body><input type="text" name="public_note" aria-label="Public note"><button aria-label="Delete vault">Delete vault</button></body></html>',
  });
  await assert.rejects(
    healerRuntime.invoke(METHODS.ROUTINES_RUN, { routineId: 'pw-heal-guard', tabId: vaultTab.tabId, args: { secret: 'TOP-SECRET' } }),
    /password \/ non-password input boundary/i,
  );

  // Interactive MCP/CLI pauseForHeal -> awaiting_heal -> resume({ runId, healRef }) + pinned version conflict check!
  const interactiveRuntime = new FloorpNativeRuntime({ seedDemo: false });
  await interactiveRuntime.invoke(METHODS.ROUTINES_SAVE, {
    id: 'mcp-heal-flow',
    name: 'MCP Heal Flow',
    urlPattern: 'https://app.example.test/panel',
    steps: [
      { id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Synchronize Ledger', labelTokens: ['synchronize', 'ledger'] } },
    ],
  });
  const panelTab = await interactiveRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://app.example.test/panel',
    html: '<html><body><input type="text" aria-label="Search"><button aria-label="Launch Sync">Launch Sync</button><button aria-label="Delete everything">Delete everything</button></body></html>',
  });
  const awaiting = await interactiveRuntime.invoke(METHODS.ROUTINES_RUN, {
    routineId: 'mcp-heal-flow',
    tabId: panelTab.tabId,
    pauseForHeal: true,
  });
  assert.equal(awaiting.status, 'awaiting_heal');
  assert.ok(awaiting.compactSnapshot.includes('Launch Sync'));

  // Resuming with incompatible textbox @e1 MUST fail
  await assert.rejects(
    interactiveRuntime.invoke(METHODS.ROUTINES_RESUME, { runId: awaiting.runId, healRef: '@e1' }),
    /Incompatible target role/i,
  );
  // Pause again and resume with valid button @e2 -> completes and patches to v2!
  const awaiting2 = await interactiveRuntime.invoke(METHODS.ROUTINES_RUN, {
    routineId: 'mcp-heal-flow',
    tabId: panelTab.tabId,
    pauseForHeal: true,
    dryRunHeals: true,
  });
  const healedInteractive = await interactiveRuntime.invoke(METHODS.ROUTINES_RESUME, { runId: awaiting2.runId, healRef: '@e2' });
  assert.equal(healedInteractive.status, 'completed');
  assert.equal(healedInteractive.healsApplied[0].tier, 2);
  assert.equal(healedInteractive.routineVersion, 1, 'dryRunHeals: true must NOT increment stored routine version');

  // Version-pinned checkpoint MUST fail if routine is modified while paused!
  const awaiting3 = await interactiveRuntime.invoke(METHODS.ROUTINES_RUN, {
    routineId: 'mcp-heal-flow',
    tabId: panelTab.tabId,
    pauseForHeal: true,
  });
  const liveRec = await interactiveRuntime.invoke(METHODS.ROUTINES_GET, { routineId: 'mcp-heal-flow' });
  await interactiveRuntime.invoke(METHODS.ROUTINES_SAVE, { ...liveRec, description: 'Edited while paused' });
  await assert.rejects(
    interactiveRuntime.invoke(METHODS.ROUTINES_RESUME, { runId: awaiting3.runId, healRef: '@e2' }),
    /modified while paused/i,
  );

  // 5. Transactional end-of-run auto-patching: if a later assert fails, earlier Tier-1 heals MUST NOT commit!
  await interactiveRuntime.invoke(METHODS.ROUTINES_SAVE, {
    id: 'tx-patch-test',
    name: 'TX Patch Test',
    urlPattern: 'https://ops.example.test/orders',
    steps: [
      { id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Replay selected', labelTokens: ['replay', 'selected'], headings: ['pending orders'] } },
      { id: 's2', kind: 'assert', textContains: 'IMPOSSIBLE_TEXT_ASSERTION' },
    ],
  });
  const txTab = await interactiveRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://ops.example.test/orders',
    html: '<html><body><main><h1>Pending Orders</h1><button aria-label="Retry selected webhooks">Retry selected webhooks</button></main></body></html>',
  });
  await assert.rejects(
    interactiveRuntime.invoke(METHODS.ROUTINES_RUN, { routineId: 'tx-patch-test', tabId: txTab.tabId }),
    /Assert failed/i,
  );
  const afterFailedTx = await interactiveRuntime.invoke(METHODS.ROUTINES_GET, { routineId: 'tx-patch-test' });
  assert.equal(afterFailedTx.version, 1, 'transactional auto-patch must NOT commit when a later step fails');

  // 6. Recording captures metadata-only read/harExport, scrubs password pressKey & sensitive URL query params, and suggests strictly per (cookieStoreId, tabId)!
  const recTab = await interactiveRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://app.example.test/item?token=LEAK_ME&view=summary',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><main><input type="password" name="pin" aria-label="PIN"><button aria-label="Load">Load</button></main></body></html>',
  });
  await interactiveRuntime.invoke(METHODS.ROUTINES_RECORD_START, { id: 'meta-flow', tabId: recTab.tabId, cookieStoreId: 'firefox-container-1' });
  const recSnap = await interactiveRuntime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: recTab.tabId });
  await interactiveRuntime.invoke(METHODS.PAGE_ACT, { tabId: recTab.tabId, ref: recSnap.nodes[0].ref, action: 'pressKey', key: '9' });
  await interactiveRuntime.invoke(METHODS.PAGE_ACT, { tabId: recTab.tabId, ref: recSnap.nodes[0].ref, action: 'pressKey', key: 'Enter' });
  await interactiveRuntime.invoke(METHODS.PAGE_READ, { tabId: recTab.tabId });
  await interactiveRuntime.invoke(METHODS.HAR_EXPORT, { tabId: recTab.tabId, scrubSecrets: true });
  const recStopped = await interactiveRuntime.invoke(METHODS.ROUTINES_RECORD_STOP, { autoSave: true });
  const serializedRec = JSON.stringify(recStopped.saved);
  assert.equal(serializedRec.includes('LEAK_ME'), false, 'sensitive URL query params must be stripped from recorded steps');
  assert.equal(serializedRec.includes('"key":"9"'), false, 'printable keystrokes on password controls must never be recorded');
  assert.ok(recStopped.saved.steps.some(s => s.kind === 'read'), 'metadata-only read step must be recorded');
  assert.ok(recStopped.saved.steps.some(s => s.kind === 'harExport'), 'metadata-only harExport step must be recorded');

  // Interleaved tabs in different containers MUST NOT merge into a cross-tab suggestion!
  const mineRuntime = new FloorpNativeRuntime({ seedDemo: false });
  const tA = await mineRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://a.example.test/page',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><button aria-label="Alpha">Alpha</button></body></html>',
  });
  const tB = await mineRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://b.example.test/page',
    cookieStoreId: 'firefox-container-2',
    html: '<html><body><button aria-label="Beta">Beta</button></body></html>',
  });
  const sA = await mineRuntime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: tA.tabId });
  const sB = await mineRuntime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: tB.tabId });
  // Alternate 1 click on Tab A then 1 click on Tab B twice -> wait: within Tab A alone, Alpha->Alpha happens 1x, whereas if not partitioned Alpha->Beta would happen 2x!
  await mineRuntime.invoke(METHODS.PAGE_ACT, { tabId: tA.tabId, ref: sA.nodes[0].ref, action: 'click' });
  await mineRuntime.invoke(METHODS.PAGE_ACT, { tabId: tB.tabId, ref: sB.nodes[0].ref, action: 'click' });
  await mineRuntime.invoke(METHODS.PAGE_ACT, { tabId: tA.tabId, ref: sA.nodes[0].ref, action: 'click' });
  await mineRuntime.invoke(METHODS.PAGE_ACT, { tabId: tB.tabId, ref: sB.nodes[0].ref, action: 'click' });
  const interSugs = await mineRuntime.invoke(METHODS.ROUTINES_SUGGEST, { minOccurrences: 2, minSteps: 2 });
  assert.equal(
    interSugs.some(s => s.proposedRoutine.steps.some(st => st.anchor?.label === 'Alpha') && s.proposedRoutine.steps.some(st => st.anchor?.label === 'Beta')),
    false,
    'interleaved tabs/containers must NEVER blend into one suggested routine',
  );
});

test('Round 2 hardening: root-page matching, per-container recording & eviction isolation, incarnation pinning, strict disk integrity, action-time checks, and URL scrubbing', async (t) => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), 'floorp-routines-r2-'));
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  // 1. Root-page URL pattern matches its own root URL AND wildcard origins are rejected!
  assert.equal(generalizeUrlPattern('https://root.example.test/'), 'https://root.example.test/');
  assert.equal(matchUrlPattern('https://root.example.test/', 'https://root.example.test/'), true);
  assert.equal(matchUrlPattern('https://root.example.test', 'https://root.example.test/'), true);
  assert.equal(extractOrigin('https://*'), '');
  assert.equal(extractOrigin('https://*.example.test/path'), '');

  // Shared URL sanitizer strips userinfo, OAuth fragments, and camelCase/snake_case credential query params
  const scrubbed = sanitizeUrlForStorage('https://alice:hunter2@app.example.test/cb?accessToken=AAA&sessionId=BBB&view=list#access_token=CCC');
  assert.equal(scrubbed, 'https://app.example.test/cb?view=list');
  assert.equal(sanitizeUrlForDiagnostics('https://alice:hunter2@app.example.test/cb?view=list#frag'), 'https://app.example.test/cb');

  // Record & replay on a root page ('https://root.example.test/') succeeds cleanly!
  const rootRuntime = new FloorpNativeRuntime({ seedDemo: false });
  const rootTab = await rootRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://root.example.test/',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><main><button aria-label="Open Dashboard">Open Dashboard</button></main></body></html>',
  });
  await rootRuntime.invoke(METHODS.ROUTINES_RECORD_START, { id: 'root-flow', tabId: rootTab.tabId, cookieStoreId: 'firefox-container-1' });
  const rootSnap = await rootRuntime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: rootTab.tabId });
  await rootRuntime.invoke(METHODS.PAGE_ACT, { tabId: rootTab.tabId, ref: rootSnap.nodes[0].ref, action: 'click' });
  const rootStopped = await rootRuntime.invoke(METHODS.ROUTINES_RECORD_STOP, { autoSave: true });
  assert.equal(rootStopped.saved.urlPattern, 'https://root.example.test/');
  const rootReplay = await rootRuntime.invoke(METHODS.ROUTINES_RUN, { routineId: 'root-flow', tabId: rootTab.tabId });
  assert.equal(rootReplay.status, 'completed');

  // 2. RoutineRunner does NOT double-count siteMemory visits or leak container-1 tab into firefox-default!
  const unscopedRunRt = new FloorpNativeRuntime({ seedDemo: false });
  const c1Tab = await unscopedRunRt.invoke(METHODS.TABS_OPEN, {
    url: 'https://isolated.example.test/app',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><button aria-label="Ping">Ping</button></body></html>',
  });
  await unscopedRunRt.invoke(METHODS.ROUTINES_SAVE, {
    id: 'unscoped-ping',
    urlPattern: 'https://isolated.example.test/app',
    cookieStoreId: null,
    steps: [{ id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Ping', labelTokens: ['ping'] } }],
  });
  await unscopedRunRt.invoke(METHODS.ROUTINES_RUN, { routineId: 'unscoped-ping', tabId: c1Tab.tabId });
  const memEntries = await unscopedRunRt.invoke(METHODS.ROUTINES_SITE_MEMORY, { origin: 'isolated.example.test' });
  assert.equal(memEntries.length, 1, 'unscoped routine running on container-1 tab must NOT create a duplicate firefox-default site-memory entry');
  assert.equal(memEntries[0].cookieStoreId, 'firefox-container-1');
  assert.equal(memEntries[0].visits, 1, 'PAGE_SNAPSHOT must record exactly 1 visit without double-counting');

  // 3. Multi-container scoped session MUST specify explicit cookieStoreId on recordStart; per-container slots never clobber!
  const multiScoped = new FloorpNativeRuntime({
    seedDemo: false,
    policy: createCapabilityPolicy(ALL_CAPABILITIES, { allowedContainerIds: ['firefox-container-1', 'firefox-container-2'] }),
  });
  await assert.rejects(
    multiScoped.invoke(METHODS.ROUTINES_RECORD_START, { id: 'ambig-rec' }),
    (err) => err.rpcCode === ERROR_CODES.INVALID_PARAMS,
  );
  // Start independent recordings in container-1 and container-2 -> stopping container-1 leaves container-2 intact!
  await multiScoped.invoke(METHODS.ROUTINES_RECORD_START, { id: 'rec-c1', cookieStoreId: 'firefox-container-1' });
  await multiScoped.invoke(METHODS.ROUTINES_RECORD_START, { id: 'rec-c2', cookieStoreId: 'firefox-container-2' });
  const c2TabRec = await multiScoped.invoke(METHODS.TABS_OPEN, {
    url: 'https://c2.example.test/home',
    cookieStoreId: 'firefox-container-2',
    html: '<html><body><button aria-label="C2 Go">C2 Go</button></body></html>',
  });
  const c2SnapRec = await multiScoped.invoke(METHODS.PAGE_SNAPSHOT, { tabId: c2TabRec.tabId });
  await multiScoped.invoke(METHODS.PAGE_ACT, { tabId: c2TabRec.tabId, ref: c2SnapRec.nodes[0].ref, action: 'click' });
  const stopC1 = await multiScoped.invoke(METHODS.ROUTINES_RECORD_STOP, { cookieStoreId: 'firefox-container-1', autoSave: false });
  assert.equal(stopC1.stepCount, 0, 'container-1 recording must NEVER capture container-2 events');
  const stopC2 = await multiScoped.invoke(METHODS.ROUTINES_RECORD_STOP, { cookieStoreId: 'firefox-container-2', autoSave: true });
  assert.equal(stopC2.stepCount, 1);
  assert.equal(stopC2.saved.cookieStoreId, 'firefox-container-2');

  // 4. Scoped eviction refusal: container-2 CANNOT evict container-1 routines at store capacity!
  const capRuntime = new FloorpNativeRuntime({
    seedDemo: false,
    maxRoutines: 4,
  });
  for (let i = 1; i <= 4; i++) {
    await capRuntime.invoke(METHODS.ROUTINES_SAVE, {
      id: `c1-r${i}`,
      cookieStoreId: 'firefox-container-1',
      steps: [{ id: 's1', kind: 'navigate', url: `https://c1.example.test/${i}` }],
    });
  }
  const c2Store = new BoundedRoutineStore({ maxRoutines: 4 });
  for (let i = 1; i <= 4; i++) {
    c2Store.save({ id: `c1-r${i}`, cookieStoreId: 'firefox-container-1', steps: [{ id: 's1', kind: 'navigate', url: `https://c1.example.test/${i}` }] });
  }
  assert.throws(
    () => c2Store.save(
      { id: 'c2-new', cookieStoreId: 'firefox-container-2', steps: [{ id: 's1', kind: 'navigate', url: 'https://c2.example.test/' }] },
      { allowedContainers: ['firefox-container-2'] },
    ),
    (err) => err.rpcCode === ERROR_CODES.MEMORY_LIMIT_EXCEEDED,
    'scoped save at capacity must refuse to evict routines owned by another container',
  );
  assert.ok(c2Store.get('c1-r1'), 'container-1 routine must remain intact after rejected container-2 save');

  // 5. Incarnation UUID prevents stale v1 checkpoint resume after delete + recreate of same routine ID!
  const incRt = new FloorpNativeRuntime({ seedDemo: false });
  await incRt.invoke(METHODS.ROUTINES_SAVE, {
    id: 'inc-test',
    urlPattern: 'https://inc.example.test/page',
    steps: [{ id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Original Button', labelTokens: ['original', 'button'] } }],
  });
  const incTab = await incRt.invoke(METHODS.TABS_OPEN, {
    url: 'https://inc.example.test/page',
    html: '<html><body><button aria-label="Totally Different">Totally Different</button></body></html>',
  });
  const incPaused = await incRt.invoke(METHODS.ROUTINES_RUN, { routineId: 'inc-test', tabId: incTab.tabId, pauseForHeal: true });
  assert.equal(incPaused.status, 'awaiting_heal');
  await incRt.invoke(METHODS.ROUTINES_DELETE, { routineId: 'inc-test' });
  const recreated = await incRt.invoke(METHODS.ROUTINES_SAVE, {
    id: 'inc-test',
    urlPattern: 'https://inc.example.test/page',
    steps: [{ id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Replacement Button', labelTokens: ['replacement', 'button'] } }],
  });
  assert.equal(recreated.version, 1, 'recreated routine starts back at v1');
  await assert.rejects(
    incRt.invoke(METHODS.ROUTINES_RESUME, { runId: incPaused.runId, healRef: '@e1' }),
    /new incarnation/i,
    'paused v1 checkpoint must NEVER resume against a recreated v1 routine with a different incarnationId',
  );

  // 6. Interactive healRef snapshot binding rejects shifted DOM targets & mismatched expectedSnapshotVersion!
  const shiftRt = new FloorpNativeRuntime({ seedDemo: false });
  await shiftRt.invoke(METHODS.ROUTINES_SAVE, {
    id: 'shift-test',
    urlPattern: 'https://shift.example.test/app',
    steps: [{ id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Sync Data', labelTokens: ['sync', 'data'] } }],
  });
  const shiftTab = await shiftRt.invoke(METHODS.TABS_OPEN, {
    url: 'https://shift.example.test/app',
    html: '<html><body><button aria-label="Launch Worker">Launch Worker</button></body></html>',
  });
  const pShift = await shiftRt.invoke(METHODS.ROUTINES_RUN, { routineId: 'shift-test', tabId: shiftTab.tabId, pauseForHeal: true });
  assert.equal(pShift.status, 'awaiting_heal');
  // Mutate page so @e1 becomes a different button before resume!
  await shiftRt.invoke(METHODS.TABS_NAVIGATE, {
    tabId: shiftTab.tabId,
    url: 'https://shift.example.test/app',
    html: '<html><body><button aria-label="Different Button">Different Button</button><button aria-label="Launch Worker">Launch Worker</button></body></html>',
  });
  await assert.rejects(
    shiftRt.invoke(METHODS.ROUTINES_RESUME, { runId: pShift.runId, healRef: '@e1' }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF,
    'interactive healRef must fail fast when DOM control at ref shifted between pause and resume',
  );

  // 7. Password steps require concrete origin at BOTH save time AND legacy replay time (no empty or wildcard origin)!
  const secFile = path.join(tmpDir, 'legacy-secret.json');
  assert.throws(
    () => c2Store.save({
      id: 'unbound-pw',
      urlPattern: '',
      steps: [{ id: 's1', kind: 'act', action: 'fill', valueParam: 'secret', anchor: { role: 'textbox', label: 'PW', isPassword: true } }],
    }),
    /concrete origin urlPattern/i,
  );
  assert.throws(
    () => c2Store.save({
      id: 'wildcard-pw',
      urlPattern: 'https://*',
      steps: [{ id: 's1', kind: 'act', action: 'fill', valueParam: 'secret', anchor: { role: 'textbox', label: 'PW', isPassword: true } }],
    }),
    /concrete origin urlPattern/i,
  );
  // Legacy on-disk routine lacking urlPattern MUST still be blocked at replay time!
  writeFileSync(secFile, JSON.stringify({
    version: '1.3.0',
    generation: 1,
    routines: [{
      id: 'legacy-pw',
      name: 'Legacy PW',
      urlPattern: '',
      cookieStoreId: 'firefox-container-1',
      version: 1,
      steps: [{ id: 's1', kind: 'act', action: 'fill', valueParam: 'secret', anchor: { role: 'textbox', tag: 'input', label: 'PW', labelTokens: ['pw'], inputType: 'password', isPassword: true } }],
    }],
  }), 'utf8');
  const legacyRt = new FloorpNativeRuntime({ seedDemo: false, routinesFile: secFile });
  const legacyTab = await legacyRt.invoke(METHODS.TABS_OPEN, {
    url: 'https://any.example.test/login',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><input type="password" aria-label="PW"></body></html>',
  });
  await assert.rejects(
    legacyRt.invoke(METHODS.ROUTINES_RUN, { routineId: 'legacy-pw', tabId: legacyTab.tabId, args: { secret: 'TOP-SECRET' } }),
    /no bound origin urlPattern/i,
  );

  // 8. Strict disk integrity: corrupt or deleted-after-init file fails loudly; dryRunHeals writes NOTHING to disk!
  const dryFile = path.join(tmpDir, 'dry.json');
  const dryRt = new FloorpNativeRuntime({ seedDemo: false, routinesFile: dryFile });
  await dryRt.invoke(METHODS.ROUTINES_SAVE, {
    id: 'dry-routine',
    urlPattern: 'https://ops.example.test/orders',
    cookieStoreId: 'firefox-container-1',
    steps: [{ id: 's1', kind: 'act', action: 'click', anchor: { role: 'button', tag: 'button', label: 'Replay selected', labelTokens: ['replay', 'selected'], headings: ['pending orders'] } }],
  });
  const beforeDisk = readFileSync(dryFile, 'utf8');
  const dryTab = await dryRt.invoke(METHODS.TABS_OPEN, {
    url: 'https://ops.example.test/orders',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><main><h1>Pending Orders</h1><button aria-label="Retry selected webhooks">Retry selected webhooks</button></main></body></html>',
  });
  const dryRes = await dryRt.invoke(METHODS.ROUTINES_RUN, { routineId: 'dry-routine', tabId: dryTab.tabId, dryRunHeals: true });
  assert.equal(dryRes.status, 'completed');
  assert.equal(readFileSync(dryFile, 'utf8'), beforeDisk, 'dryRunHeals: true must NOT write patches OR telemetry to disk');

  // Corrupt disk file -> write MUST fail loudly (never silently overwrite) and roll back in-memory state!
  writeFileSync(dryFile, '{corrupt-json', 'utf8');
  await assert.rejects(
    dryRt.invoke(METHODS.ROUTINES_SAVE, {
      id: 'after-corrupt',
      cookieStoreId: 'firefox-container-1',
      steps: [{ id: 's1', kind: 'navigate', url: 'https://ops.example.test/orders' }],
    }),
    /unreadable or corrupt/i,
  );
  // Missing file after initialization -> write MUST fail loudly!
  rmSync(dryFile, { force: true });
  await assert.rejects(
    dryRt.invoke(METHODS.ROUTINES_SAVE, {
      id: 'after-delete',
      cookieStoreId: 'firefox-container-1',
      steps: [{ id: 's1', kind: 'navigate', url: 'https://ops.example.test/orders' }],
    }),
    /disappeared unexpectedly/i,
  );

  // 9. Action-time validation in page.act blocks origin or password state mismatch!
  const actTab = await rootRuntime.invoke(METHODS.TABS_OPEN, {
    url: 'https://safe.example.test/form',
    cookieStoreId: 'firefox-container-1',
    html: '<html><body><input type="text" aria-label="Note"></body></html>',
  });
  const actSnap = await rootRuntime.invoke(METHODS.PAGE_SNAPSHOT, { tabId: actTab.tabId });
  await assert.rejects(
    rootRuntime.invoke(METHODS.PAGE_ACT, {
      tabId: actTab.tabId,
      ref: actSnap.nodes[0].ref,
      action: 'fill',
      value: 'SECRET',
      expectedVersion: actSnap.snapshotVersion,
      expectedPassword: true,
    }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF && /password state changed/i.test(err.message),
  );
  await assert.rejects(
    rootRuntime.invoke(METHODS.PAGE_ACT, {
      tabId: actTab.tabId,
      ref: actSnap.nodes[0].ref,
      action: 'fill',
      value: 'ok',
      expectedVersion: actSnap.snapshotVersion,
      expectedOrigin: 'https://other.example.test',
    }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF && /origin changed/i.test(err.message),
  );
  // Query-only & hash-only URL changes MUST fail action-time full canonical URL check!
  await assert.rejects(
    rootRuntime.invoke(METHODS.PAGE_ACT, {
      tabId: actTab.tabId,
      ref: actSnap.nodes[0].ref,
      action: 'fill',
      value: 'ok',
      expectedVersion: actSnap.snapshotVersion,
      expectedUrl: 'https://safe.example.test/form?step=1',
    }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF && /query, or hash/i.test(err.message),
  );
  await assert.rejects(
    rootRuntime.invoke(METHODS.PAGE_ACT, {
      tabId: actTab.tabId,
      ref: actSnap.nodes[0].ref,
      action: 'fill',
      value: 'ok',
      expectedVersion: actSnap.snapshotVersion,
      expectedUrl: 'https://safe.example.test/form#/other',
    }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF && /query, or hash/i.test(err.message),
  );

  // 10. Round 3 fixes: link hrefPath identity on healRef, human_gate rejecting healRef, telemetry version check, urlPattern sanitization, strict structural load validation!
  const linkRt = new FloorpNativeRuntime({ seedDemo: false });
  await linkRt.invoke(METHODS.ROUTINES_SAVE, {
    id: 'link-heal-test',
    urlPattern: 'https://alice:pw@links.example.test/dir/*?token=SECRET_Q#access_token=SECRET_H',
    steps: [{ id: 's1', kind: 'act', action: 'click', anchor: { role: 'link', tag: 'a', label: 'Open Billing', labelTokens: ['open', 'billing'], hrefPath: '/billing' } }],
  });
  const storedLink = await linkRt.invoke(METHODS.ROUTINES_GET, { routineId: 'link-heal-test' });
  assert.equal(storedLink.urlPattern, 'https://links.example.test/dir/*', 'urlPattern must strip userinfo, query, and fragment while preserving wildcards');

  const linkTab = await linkRt.invoke(METHODS.TABS_OPEN, {
    url: 'https://links.example.test/dir/1',
    html: '<html><body><a href="/safe-invoice">Invoices</a></body></html>',
  });
  const linkPaused = await linkRt.invoke(METHODS.ROUTINES_RUN, { routineId: 'link-heal-test', tabId: linkTab.tabId, pauseForHeal: true });
  assert.equal(linkPaused.status, 'awaiting_heal');
  // Change ONLY the href destination while keeping exact same ref, tag, role, and label!
  await linkRt.invoke(METHODS.TABS_NAVIGATE, {
    tabId: linkTab.tabId,
    url: 'https://links.example.test/dir/1',
    html: '<html><body><a href="/evil-transfer">Invoices</a></body></html>',
  });
  await assert.rejects(
    linkRt.invoke(METHODS.ROUTINES_RESUME, { runId: linkPaused.runId, healRef: '@e1' }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF,
    'interactive healRef must reject same-label link whose hrefPath destination changed',
  );

  // Human-gate checkpoint MUST reject healRef on resume!
  const gateOnlyTab = await linkRt.invoke(METHODS.TABS_OPEN, {
    url: 'https://links.example.test/dir/2',
    html: '<html><body><h1>Verify you are human</h1><div class="cf-turnstile"></div></body></html>',
  });
  const gatePaused = await linkRt.invoke(METHODS.ROUTINES_RUN, { routineId: 'link-heal-test', tabId: gateOnlyTab.tabId });
  assert.equal(gatePaused.status, 'awaiting_human');
  await assert.rejects(
    linkRt.invoke(METHODS.ROUTINES_RESUME, { runId: gatePaused.runId, healRef: '@e1' }),
    (err) => err.rpcCode === ERROR_CODES.INVALID_PARAMS && /awaiting_heal/i.test(err.message),
    'human_gate checkpoint must NEVER accept healRef on resume',
  );

  // Telemetry MUST require BOTH incarnationId AND exact version (same-incarnation version bump skips stale telemetry)
  const telStore = new BoundedRoutineStore();
  const tv1 = telStore.save({ id: 'tel-ver', steps: [{ id: 's1', kind: 'navigate', url: 'https://t.example.test/' }] });
  const tv2 = telStore.save({ ...tv1, name: 'Tel Ver v2' });
  assert.equal(tv2.incarnationId, tv1.incarnationId);
  assert.equal(tv2.version, 2);
  telStore.recordRunTelemetry('tel-ver', { succeeded: true, heals: 0, tokensSaved: 450, llmTurnsAvoided: 1 }, tv1.incarnationId, tv1.version);
  assert.equal(telStore.get('tel-ver').stats.runsTotal, 0, 'stale v1 run telemetry must not mutate v2 stats');
  telStore.recordRunTelemetry('tel-ver', { succeeded: true, heals: 0, tokensSaved: 450, llmTurnsAvoided: 1 }, tv2.incarnationId, tv2.version);
  assert.equal(telStore.get('tel-ver').stats.runsTotal, 1, 'matching incarnation + version updates stats cleanly');

  // Structurally corrupt store files MUST throw on load instead of silently dropping records!
  const badShapeFile = path.join(tmpDir, 'bad-shape.json');
  writeFileSync(badShapeFile, JSON.stringify({ version: '1.3.0', generation: 1, routines: 'not-an-array' }), 'utf8');
  assert.throws(() => new BoundedRoutineStore({ filePath: badShapeFile }), /"routines" must be an array/i);

  const badRecFile = path.join(tmpDir, 'bad-rec.json');
  writeFileSync(badRecFile, JSON.stringify({ version: '1.3.0', generation: 1, routines: [{ id: 'broken', steps: [] }] }), 'utf8');
  assert.throws(() => new BoundedRoutineStore({ filePath: badRecFile }), /invalid step count/i);

  // Round 4 & 5 fixes: network-path `//`, embedded `://` in pathname, & oversized userinfo stripped from both sanitizers!
  assert.equal(sanitizeUrlPattern('//user:secret@example.test/path/*?q=1#x'), '//example.test/path/*');
  assert.equal(sanitizeUrlPattern('//user:secret@example.test/path/https://other.test/*?q=1#x'), '//example.test/path/https://other.test/*');
  assert.equal(sanitizeUrlForStorage('//user:secret@example.test/path/https://other.test/*?q=1#x'), '//example.test/path/https://other.test/*');
  assert.equal(sanitizeUrlPattern(`https://${'u'.repeat(1500)}:supersecret@example.test/orders/*?token=1`), 'https://example.test/orders/*');

  const dupIdFile = path.join(tmpDir, 'dup-id.json');
  writeFileSync(dupIdFile, JSON.stringify({
    version: '1.3.0',
    generation: 1,
    routines: [
      { id: 'same/id', steps: [{ id: 's1', kind: 'navigate', url: 'https://a.example.test/' }] },
      { id: 'same:id', steps: [{ id: 's1', kind: 'navigate', url: 'https://b.example.test/' }] },
    ],
  }), 'utf8');
  assert.throws(() => new BoundedRoutineStore({ filePath: dupIdFile }), /duplicate canonical routine id/i);

  const oversizedRevFile = path.join(tmpDir, 'oversized-rev.json');
  writeFileSync(oversizedRevFile, JSON.stringify({
    version: '1.3.0',
    generation: 1,
    routines: [{
      id: 'rev-overflow',
      steps: [{ id: 's1', kind: 'navigate', url: 'https://a.example.test/' }],
      revisions: [
        { version: 1, steps: [] }, // Corrupt prefix entry MUST NOT be silently sliced away!
        { version: 2, steps: [{ id: 's1', kind: 'navigate', url: 'https://a.example.test/' }] },
        { version: 3, steps: [{ id: 's1', kind: 'navigate', url: 'https://a.example.test/' }] },
      ],
    }],
  }), 'utf8');
  assert.throws(() => new BoundedRoutineStore({ filePath: oversizedRevFile, maxRevisionsPerRoutine: 2 }), /exceeding maxRevisions/i);
});
