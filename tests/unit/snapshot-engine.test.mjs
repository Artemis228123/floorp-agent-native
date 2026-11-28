import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildAriaSnapshot, detectHumanGate, EphemeralRefRegistry } from '../../snapshot-engine/aria-tree.mjs';
import { diffAriaSnapshots } from '../../snapshot-engine/diff-engine.mjs';
import { extractReadableMarkdown } from '../../snapshot-engine/readability.mjs';

const NOISY_HTML = `<!doctype html>
<html>
<head>
  <title>Deploy Queue</title>
  <style>${'.card{border:1px solid #333;padding:12px;margin:8px;display:flex}'.repeat(35)}</style>
  <script>${'window.__BUNDLE_CHUNK__=["a","b","c","d","e","f"];'.repeat(30)}</script>
</head>
<body>
  <nav><a href="/home">Home</a><a href="/settings">Settings</a></nav>
  <main>
    <h1>Release Queue</h1>
    <p>Two releases await sign-off. Verify staging SHA before promoting.</p>
    <input type="search" aria-label="Filter releases" placeholder="Search SHA">
    <button aria-label="Promote v2.4">Promote v2.4</button>
    <button disabled aria-label="Force rollback">Force rollback</button>
    <a href="https://ci.example.test/runs/91">Build log</a>
    <a href="https://ci.example.test/runs/91">Same build log</a>
  </main>
  <footer>Copyright Example Corp legal privacy analytics</footer>
</body>
</html>`;

test('Readability Markdown strips scripts/styles/chrome, deduplicates links, and saves >= 85% tokens', () => {
  const res = extractReadableMarkdown(NOISY_HTML, { url: 'https://deploy.example.test/queue' });
  assert.match(res.markdown, /# Deploy Queue/);
  assert.match(res.markdown, /Release Queue/);
  assert.doesNotMatch(res.markdown, /__BUNDLE_CHUNK__/);
  assert.doesNotMatch(res.markdown, /border:1px solid/);
  assert.equal(res.linkCount, 1, 'duplicate URLs must be deduplicated into one link reference');
  assert.ok(res.savings.reductionPercent >= 85, `Expected >=85% token reduction, got ${res.savings.reductionPercent}%`);
});

test('Compact @eN ARIA snapshot tracks disabled/obscured actionability and human gates', () => {
  const snap = buildAriaSnapshot(NOISY_HTML, { url: 'https://deploy.example.test/queue', snapshotVersion: 1 });
  assert.equal(snap.humanGate.detected, false);
  assert.ok(snap.nodes.length >= 4);
  const promote = snap.nodes.find(n => n.label === 'Promote v2.4');
  const rollback = snap.nodes.find(n => n.label === 'Force rollback');
  assert.equal(promote.actionable, true);
  assert.equal(rollback.disabled, true);
  assert.equal(rollback.actionable, false);
  assert.ok(snap.savings.reductionPercent >= 85);

  const modalHtml = `<html><head><title>Modal</title></head><body><button aria-label="Behind">Behind</button><div role="dialog" aria-modal="true" aria-label="Consent"><button data-in-modal="true" aria-label="Accept">Accept</button></div></body></html>`;
  const modalSnap = buildAriaSnapshot(modalHtml);
  const behind = modalSnap.nodes.find(n => n.label === 'Behind');
  const inside = modalSnap.nodes.find(n => n.label === 'Accept');
  assert.equal(behind.obscuredBy, 'Consent');
  assert.equal(behind.actionable, false);
  assert.equal(inside.obscuredBy, null);
  assert.equal(inside.actionable, true);

  const gate = detectHumanGate('<html><body><h1>Verify you are human</h1><div class="cf-turnstile"></div></body></html>');
  assert.equal(gate.detected, true);
});

test('Turn-to-turn diff emits only changed nodes and EphemeralRefRegistry invalidates across epochs', () => {
  const snap1 = buildAriaSnapshot(NOISY_HTML, { snapshotVersion: 1 });
  const snap2 = buildAriaSnapshot(NOISY_HTML.replace('aria-label="Promote v2.4">Promote v2.4</button>', 'aria-label="Promoted v2.4">Promoted v2.4</button>'), { snapshotVersion: 2 });
  const diff = diffAriaSnapshots(snap1, snap2);
  assert.equal(diff.fullReset, false);
  assert.equal(diff.changed.length, 1);
  assert.equal(diff.added.length, 0);
  assert.equal(diff.removed.length, 0);
  assert.ok(diff.tokenSavingsVsFull.diffTokens < diff.tokenSavingsVsFull.fullTokens);

  const reg = new EphemeralRefRegistry();
  const epoch1 = reg.reset();
  const nodeObj = { id: 'btn-1' };
  reg.bind('@e1', nodeObj);
  assert.equal(reg.resolve('@e1', epoch1).ok, true);
  const epoch2 = reg.reset();
  assert.equal(reg.size, 0);
  assert.equal(reg.resolve('@e1', epoch1).stale, true);
  assert.equal(reg.resolve('@e1', epoch2).stale, true);
});
