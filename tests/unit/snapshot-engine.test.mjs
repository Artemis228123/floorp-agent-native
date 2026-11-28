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

test('Readability Markdown strips chrome, protects escaped HTML in <code>, handles heading links, multi-article, unsafe schemes, 40-link cap, and strict maxChars', () => {
  const res = extractReadableMarkdown(NOISY_HTML, { url: 'https://deploy.example.test/queue' });
  assert.match(res.markdown, /# Deploy Queue/);
  assert.match(res.markdown, /Release Queue/);
  assert.doesNotMatch(res.markdown, /__BUNDLE_CHUNK__/);
  assert.doesNotMatch(res.markdown, /border:1px solid/);
  assert.equal(res.linkCount, 1, 'duplicate URLs must be deduplicated into one link reference');
  assert.ok(res.savings.reductionPercent >= 85, `Expected >=85% token reduction, got ${res.savings.reductionPercent}%`);
  assert.equal(res.savings.estimator, 'heuristic-bpe-approx');

  const complexHtml = `<!doctype html><html><head><title>Docs</title></head><body>
    <article>
      <h2><a href="https://docs.example.test/sec">Section Title</a></h2>
      <p>Use <code>&lt;div class="box"&gt;</code> and ignore <a href="JAVASCRIPT:alert(1)">bad</a>.</p>
    </article>
    <article>
      <h2>Second Article</h2>
      <p>Multi-article feed content must be preserved.</p>
      ${Array.from({ length: 45 }, (_, i) => `<a href="https://docs.example.test/item/${i}">Item ${i}</a>`).join(' ')}
    </article>
  </body></html>`;
  const parsed = extractReadableMarkdown(complexHtml, { url: 'https://docs.example.test' });
  assert.match(parsed.markdown, /## Section Title \[1\]/);
  assert.match(parsed.markdown, /`<div class="box">`/);
  assert.match(parsed.markdown, /Second Article/);
  assert.doesNotMatch(parsed.markdown, /JAVASCRIPT:/i);
  assert.equal(parsed.linkCount, 40, 'links must be capped at 40');

  const tiny = extractReadableMarkdown(complexHtml, { url: 'https://docs.example.test', maxChars: 120 });
  assert.equal(tiny.truncated, true);
  assert.ok(tiny.markdown.length <= 120, `Strict maxChars violated: ${tiny.markdown.length} > 120`);
  assert.throws(() => extractReadableMarkdown(complexHtml, { maxChars: NaN }), TypeError);
});

test('Compact @eN ARIA snapshot handles real modal ancestry without data-in-modal, quoted >, hidden ancestors, password redaction, contenteditable="false", and tightened human gate', () => {
  const snap = buildAriaSnapshot(NOISY_HTML, { url: 'https://deploy.example.test/queue', snapshotVersion: 1 });
  assert.equal(snap.humanGate.detected, false);
  assert.ok(snap.nodes.length >= 4);
  const promote = snap.nodes.find(n => n.label === 'Promote v2.4');
  const rollback = snap.nodes.find(n => n.label === 'Force rollback');
  assert.equal(promote.actionable, true);
  assert.equal(rollback.disabled, true);
  assert.equal(rollback.actionable, false);
  assert.ok(snap.savings.reductionPercent >= 85);

  // Real <dialog open> ancestry WITHOUT synthetic data-in-modal, plus closed <dialog>, hidden ancestor, quoted >, password redaction, and contenteditable="false"
  const trickyHtml = `<html><head><title>Modal</title></head><body>
    <button aria-label="Next > Step">Next &gt; Step</button>
    <div hidden><button aria-label="Hidden Child">Hidden Child</button></div>
    <dialog aria-label="Closed Dialog"><button aria-label="Inside Closed">Inside Closed</button></dialog>
    <div contenteditable="false">Not editable</div>
    <dialog open aria-label="Consent">
      <input type="password" aria-label="API Secret" value="super-secret-value">
      <button aria-label="Accept">Accept</button>
    </dialog>
  </body></html>`;
  const modalSnap = buildAriaSnapshot(trickyHtml);
  const behind = modalSnap.nodes.find(n => n.label === 'Next > Step');
  const inside = modalSnap.nodes.find(n => n.label === 'Accept');
  const pw = modalSnap.nodes.find(n => n.label === 'API Secret');
  const hiddenChild = modalSnap.nodes.find(n => n.label === 'Hidden Child');
  const closedChild = modalSnap.nodes.find(n => n.label === 'Inside Closed');
  assert.equal(behind.obscuredBy, 'Consent');
  assert.equal(behind.actionable, false);
  assert.equal(inside.obscuredBy, null);
  assert.equal(inside.actionable, true);
  assert.equal(pw.value, undefined, 'password value must never be exposed in ARIA snapshot');
  assert.equal(pw.redacted, true, 'password input must be marked redacted');
  assert.doesNotMatch(modalSnap.text, /super-secret-value/);
  assert.match(modalSnap.text, /password:redacted/);
  assert.equal(hiddenChild, undefined, 'descendants of hidden ancestors must be excluded by default');
  assert.equal(closedChild, undefined, 'descendants of closed <dialog> must be excluded by default');
  assert.equal(modalSnap.nodes.some(n => n.label === 'Not editable'), false, 'contenteditable="false" must not be indexed as textbox');

  // Hidden ancestor around <dialog open> must NEVER block visible controls;
  // plain role="dialog" without aria-modal="true" must NOT block background controls;
  // stacked visible modals must mark underlying modal controls as obscured by the top modal!
  const hiddenDialogHtml = `<html><body><button aria-label="Visible">Visible</button><div hidden><dialog open aria-label="HiddenModal"><button>InsideHidden</button></dialog></div><div role="dialog" aria-label="NonModal"><button>Modeless</button></div></body></html>`;
  const hiddenDialogSnap = buildAriaSnapshot(hiddenDialogHtml);
  assert.equal(hiddenDialogSnap.blockingModal, null);
  assert.equal(hiddenDialogSnap.nodes.find(n => n.label === 'Visible').actionable, true);

  const stackedModalHtml = `<html><body>
    <button aria-label="PageBtn">PageBtn</button>
    <dialog open aria-label="FirstModal"><button aria-label="FirstBtn">FirstBtn</button></dialog>
    <dialog open aria-label="TopModal"><button aria-label="TopBtn">TopBtn</button></dialog>
  </body></html>`;
  const stackedSnap = buildAriaSnapshot(stackedModalHtml);
  assert.equal(stackedSnap.blockingModal, 'TopModal');
  assert.equal(stackedSnap.nodes.find(n => n.label === 'PageBtn').obscuredBy, 'TopModal');
  assert.equal(stackedSnap.nodes.find(n => n.label === 'FirstBtn').obscuredBy, 'TopModal', 'underlying dialog button must be obscured by top active modal');
  assert.equal(stackedSnap.nodes.find(n => n.label === 'FirstBtn').actionable, false);
  assert.equal(stackedSnap.nodes.find(n => n.label === 'TopBtn').obscuredBy, null);
  assert.equal(stackedSnap.nodes.find(n => n.label === 'TopBtn').actionable, true);

  // Tightened humanGate detection avoids false positives on normal docs mentioning Turnstile
  const docsPage = detectHumanGate('<html><head><title>Cloudflare Docs</title></head><body><p>How to configure Turnstile widget keys in your app.</p></body></html>');
  assert.equal(docsPage.detected, false);
  const realGate = detectHumanGate('<html><body><h1>Verify you are human</h1><div class="cf-turnstile"></div></body></html>');
  assert.equal(realGate.detected, true);
});

test('Turn-to-turn diff handles URL fullReset, humanGate transitions, stable-key reindexing, and WeakRef EphemeralRefRegistry invalidation', () => {
  const snap1 = buildAriaSnapshot(NOISY_HTML, { url: 'https://deploy.example.test/queue', snapshotVersion: 1 });
  const snap2 = buildAriaSnapshot(
    NOISY_HTML.replace('aria-label="Promote v2.4">Promote v2.4</button>', 'aria-label="Promoted v2.4">Promoted v2.4</button>'),
    { url: 'https://deploy.example.test/queue', snapshotVersion: 2 },
  );
  const diff = diffAriaSnapshots(snap1, snap2);
  assert.equal(diff.fullReset, false);
  assert.equal(diff.changed.length, 1);
  assert.equal(diff.added.length, 0);
  assert.equal(diff.removed.length, 0);
  assert.ok(diff.tokenSavingsVsFull.diffTokens < diff.tokenSavingsVsFull.fullTokens);

  // Top-of-DOM banner insertion shifts every @eN index; stable-key matching should emit 1 added + reindexed, NOT N changed!
  const withBanner = NOISY_HTML.replace('<h1>Release Queue</h1>', '<button aria-label="Dismiss Banner">Dismiss Banner</button><h1>Release Queue</h1>');
  const snap3 = buildAriaSnapshot(withBanner, { url: 'https://deploy.example.test/queue', snapshotVersion: 3 });
  const bannerDiff = diffAriaSnapshots(snap1, snap3);
  assert.equal(bannerDiff.fullReset, false);
  assert.equal(bannerDiff.added.length, 1);
  assert.equal(bannerDiff.added[0].label, 'Dismiss Banner');
  assert.equal(bannerDiff.changed.length, 0);
  assert.ok(bannerDiff.reindexed.length >= 4);

  // URL change forces fullReset
  const otherUrlSnap = buildAriaSnapshot(NOISY_HTML, { url: 'https://deploy.example.test/settings', snapshotVersion: 4 });
  const urlDiff = diffAriaSnapshots(snap1, otherUrlSnap);
  assert.equal(urlDiff.fullReset, true);
  assert.equal(urlDiff.resetReason, 'url_changed');

  // humanGate appearance & clearance transitions surface explicitly even when buttons don't change
  const gateHtml = NOISY_HTML.replace('<h1>Release Queue</h1>', '<h1>Verify you are human</h1><div class="cf-turnstile"></div>');
  const gateSnap = buildAriaSnapshot(gateHtml, { url: 'https://deploy.example.test/queue', snapshotVersion: 5 });
  const gateAppeared = diffAriaSnapshots(snap1, gateSnap);
  assert.equal(gateAppeared.humanGateChanged, true);
  assert.equal(gateAppeared.humanGate.detected, true);
  assert.match(gateAppeared.text, /human_gate_detected/i);
  const gateCleared = diffAriaSnapshots(gateSnap, snap1);
  assert.equal(gateCleared.humanGateChanged, true);
  assert.equal(gateCleared.humanGate.detected, false);
  assert.match(gateCleared.text, /human_gate_cleared/i);

  // Navigating away from a gated URL to an ungated URL must report fullReset AND humanGateChanged: true!
  const navAwayFromGate = diffAriaSnapshots(gateSnap, otherUrlSnap);
  assert.equal(navAwayFromGate.fullReset, true);
  assert.equal(navAwayFromGate.resetReason, 'url_changed');
  assert.equal(navAwayFromGate.humanGateChanged, true);
  assert.equal(navAwayFromGate.humanGate.detected, false);

  // EphemeralRefRegistry WeakRef invalidation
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
