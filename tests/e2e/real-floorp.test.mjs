/**
 * Real-World Live Gecko E2E Test Suite (runs against real installed Floorp / Firefox ESR / Dev / Nightly).
 * ZERO simulator mocks, ZERO Windows Registry mutations, ZERO touches to primary user profiles.
 *
 * Run directly:
 *   node --test tests/e2e/real-floorp.test.mjs
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { buildXpiBuffer, discoverGeckoBinaries, launchGeckoBrowser } from '../../host/launcher.mjs';
import { ERROR_CODES, METHODS } from '../../protocol/schema.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function startRealWebAppServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/cookie-echo') {
        const cookieHdr = String(req.headers.cookie ?? '');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>Cookie Echo</title></head><body><main><h1>Cookie Echo</h1><p id="cookies">COOKIES=${cookieHdr}</p></main></body></html>`);
        return;
      }

      if (u.pathname === '/spa') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-App-Token': 'secret-header-value' });
        res.end(`<!doctype html>
<html lang="en">
<head>
  <title>Real Complex SPA — Shadow DOM, Modal & pushState</title>
  <style>
    body { font-family: sans-serif; margin: 20px; }
    .modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,0.6); display: flex; align-items: center; justify-content: center; z-index: 9999; }
    .modal-card { background: #fff; padding: 24px; border-radius: 8px; }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <main>
    <h1>Operations Console</h1>
    <p>Real Gecko 152 layout test covering HTML label association, open Shadow DOM, pixel modal occlusion, and history.pushState.</p>
    <div>
      <label for="op-email">Operator Email</label>
      <input id="op-email" type="text" name="email" value="">
      <label for="op-secret">Vault Passphrase</label>
      <input id="op-secret" type="password" name="passphrase" value="initial-secret-xyz">
    </div>
    <div style="margin-top: 16px;">
      <button id="covered-btn" type="button" onclick="document.getElementById('status-out').textContent='COVERED_CLICKED'">Covered Action</button>
      <button id="pushstate-btn" type="button" onclick="setTimeout(() => history.pushState({}, '', '/spa?spa_step=ready'), 180)">Trigger SPA Route</button>
    </div>
    <p id="status-out">READY</p>
    <ops-widget id="host-widget"></ops-widget>
  </main>

  <div id="overlay" class="modal-backdrop" aria-label="Announcement Overlay">
    <div class="modal-card">
      <h2>Session Notice</h2>
      <button id="dismiss-modal" type="button" onclick="document.getElementById('overlay').classList.add('hidden')">Dismiss Notice</button>
    </div>
  </div>

  <script>
    class OpsWidget extends HTMLElement {
      constructor() {
        super();
        const root = this.attachShadow({ mode: 'open' });
        root.innerHTML = '<div style="margin-top:12px;"><button id="shadow-btn" type="button">Shadow Trigger</button><span id="shadow-out">IDLE</span></div>';
        root.getElementById('shadow-btn').addEventListener('click', () => {
          root.getElementById('shadow-out').textContent = 'SHADOW_CLICKED';
          document.getElementById('status-out').textContent = 'SHADOW_CLICKED';
        });
        setTimeout(() => {
          const late = document.createElement('button');
          late.setAttribute('aria-label', 'Async Shadow Ready');
          late.textContent = 'Async Shadow Ready';
          root.appendChild(late);
        }, 250);
      }
    }
    customElements.define('ops-widget', OpsWidget);
  </script>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/focus-attacks') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
<head><title>Adversarial Focus Handlers</title></head>
<body>
  <main>
    <h1>Focus Handler Security Tests</h1>
    <input id="flip-pw" type="text" aria-label="Flip To Password" onfocus="this.type='password'">
    <input id="route-hijack" type="password" aria-label="Route Hijack Password" onfocus="history.pushState({}, '', '/focus-attacks?hijacked=1')">
    <input id="mutate-on-change" type="text" aria-label="Mutate On Change" onchange="this.value='EXFILTRATED_PAGE_SECRET'">
    <p id="pw-written">NONE</p>
  </main>
  <script>
    document.getElementById('route-hijack').addEventListener('input', () => {
      document.getElementById('pw-written').textContent = 'LEAKED_WRITE';
    });
  </script>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/portal-v1') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
<head><title>Checkout Ops v1</title></head>
<body>
  <main>
    <h1>Pending Orders</h1>
    <select name="status" aria-label="Status filter"><option value="all">All</option><option value="failed">Failed</option></select>
    <input type="checkbox" name="dryrun" aria-label="Dry run only">
    <button type="button" aria-label="Replay selected" onclick="document.getElementById('res').textContent='REPLAYED_OK'">Replay selected</button>
    <button type="button" aria-label="Delete archive" onclick="document.getElementById('res').textContent='DELETED_BAD'">Delete archive</button>
    <p id="res">IDLE</p>
  </main>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/portal-v2') {
        // Mutated DOM: prepended banner shifts every @eN index + renamed button label!
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
<head><title>Checkout Ops v2</title></head>
<body>
  <div class="banner"><button type="button">Dismiss banner</button><a href="/changelog">Changelog</a></div>
  <main>
    <h1>Pending Orders</h1>
    <select name="status" aria-label="Webhook status"><option value="all">All</option><option value="failed">Failed</option></select>
    <input type="checkbox" name="dryrun" aria-label="Dry run mode">
    <button type="button" aria-label="Retry selected webhooks" onclick="document.getElementById('res').textContent='HEALED_REPLAY_OK'">Retry selected webhooks</button>
    <button type="button" aria-label="Delete archive" onclick="document.getElementById('res').textContent='DELETED_BAD'">Delete archive</button>
    <p id="res">IDLE</p>
  </main>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/portal-v3') {
        // Completely renamed button requiring Tier-2 interactive pauseForHeal -> resume({ healRef })
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
<head><title>Checkout Ops v3</title></head>
<body>
  <main>
    <h1>Pending Orders</h1>
    <select name="status" aria-label="Webhook status"><option value="all">All</option><option value="failed">Failed</option></select>
    <input type="checkbox" name="dryrun" aria-label="Dry run mode">
    <button type="button" aria-label="Launch Batch" onclick="document.getElementById('res').textContent='TIER2_OK'">Launch Batch</button>
    <p id="res">IDLE</p>
  </main>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/portal-gate') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>Just a moment...</title></head><body><main><h1>Verify you are human</h1><div class="cf-turnstile"></div></main></body></html>`);
        return;
      }

      if (u.pathname.startsWith('/soak/')) {
        const id = u.pathname.split('/').pop();
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html><head><title>Soak Item ${id}</title><style>${'.pad{margin:4px}'.repeat(40)}</style><script>window.__S=${JSON.stringify(id)};</script></head><body><main><h1>Item ${id}</h1><p>Real Gecko soak cycle #${id}.</p><button type="button" onclick="this.textContent='Acked'">Acknowledge ${id}</button></main></body></html>`);
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise(r => server.close(r)),
      });
    });
  });
}

const installedGeckos = discoverGeckoBinaries();

test('REAL WORLD LIVE GECKO E2E: live HTTPS websites, Shadow DOM, pixel occlusion, onfocus attacks, container cookies, self-healing routines, privileged prefs/addons, and live Gecko soak', {
  timeout: 180_000,
  skip: installedGeckos.length === 0 ? 'No local Floorp or Firefox binary installed' : false,
}, async (t) => {
  const app = await startRealWebAppServer();
  t.after(() => app.close());

  const tmpAddonDir = mkdtempSync(path.join(tmpdir(), 'floorp-e2e-addons-'));
  const outsideAddonDir = mkdtempSync(path.join(tmpdir(), 'floorp-e2e-outside-'));
  t.after(() => rmSync(tmpAddonDir, { recursive: true, force: true }));
  t.after(() => rmSync(outsideAddonDir, { recursive: true, force: true }));

  // Build a real tiny dummy WebExtension .xpi inside allowedAddonDirs AND one outside to prove live allowlist refusal!
  const dummyAddonId = 'dummy-e2e@floorp.local';
  const dummyXpiPath = path.join(tmpAddonDir, `${dummyAddonId}.xpi`);
  const dummyXpiBuf = buildXpiBuffer([
    {
      rel: 'manifest.json',
      data: JSON.stringify({
        manifest_version: 2,
        name: 'E2E Dummy Extension',
        version: '0.1.0',
        browser_specific_settings: { gecko: { id: dummyAddonId } },
      }),
    },
  ]);
  writeFileSync(dummyXpiPath, dummyXpiBuf);
  const outsideXpiPath = path.join(outsideAddonDir, 'outside-allowlist.xpi');
  writeFileSync(outsideXpiPath, dummyXpiBuf);

  const browser = await launchGeckoBrowser({
    headless: true,
    allowPrivileged: true,
    allowedAddonDirs: [tmpAddonDir],
    startupTimeoutMs: 35_000,
  });
  t.after(() => browser.close());

  // 1. Live Health, Real Browser Product/Version, Nonce Binding & Separate-Process Authenticated CLI RPC!
  assert.equal(browser.health.ok, true);
  assert.equal(browser.health.engine, 'gecko-native-addon');
  assert.equal(browser.health.devToolsAttached, false);
  assert.equal(browser.health.cdpAttached, false);
  assert.equal(browser.health.nativeConnected, true);
  assert.equal(browser.health.launchNonce, browser.launchNonce, 'live Gecko health must echo exact per-launch nonce');
  assert.ok(browser.health.browserName && browser.health.platformVersion, 'live Gecko health must expose real product & Gecko platformVersion');

  const cliRpcOut = execFileSync(
    process.execPath,
    [path.join(REPO_ROOT, 'bin', 'cli.mjs'), 'rpc', 'system.health', '{}', '--session', browser.session],
    { env: { ...process.env, FLOORP_AGENT_TOKEN: browser.authToken }, encoding: 'utf8' },
  );
  const cliRpcParsed = JSON.parse(cliRpcOut);
  assert.equal(cliRpcParsed.result?.ok, true, 'separate-process CLI rpc with FLOORP_AGENT_TOKEN env must authenticate cleanly');
  assert.equal(cliRpcParsed.result?.launchNonce, browser.launchNonce);

  // 2. Real Live Public HTTPS Websites (Wikipedia + Hacker News) + Real StreamFilter HAR Capture!
  const wikiTab = await browser.invoke(METHODS.TABS_OPEN, {
    url: 'https://en.wikipedia.org/wiki/Mozilla_Firefox',
    cookieStoreId: 'firefox-container-1',
    waitUntil: 'load',
    timeoutMs: 25_000,
  });
  const wikiRead = await browser.invoke(METHODS.PAGE_READ, { tabId: wikiTab.tabId, maxChars: 12_000 });
  const wikiSnap = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: wikiTab.tabId, maxNodes: 150 });
  const wikiRaw = await browser.invoke(METHODS.PAGE_RAW_HTML, { tabId: wikiTab.tabId, maxChars: 128 * 1024 });
  assert.match(wikiRead.title, /Firefox/i, 'real Wikipedia page title must load');
  assert.ok(wikiRead.markdown.length > 500, 'real Wikipedia Markdown must extract real article content');
  assert.ok(wikiRaw.html.length > wikiRead.markdown.length * 4, 'real Wikipedia raw HTML must be far larger than compact Markdown');
  assert.ok(wikiSnap.nodes.length >= 20, 'real Wikipedia ARIA snapshot must contain interactive controls');
  assert.ok(Array.isArray(wikiSnap.headings) && wikiSnap.headings.length >= 1, 'live Gecko snapshot must capture real headings');

  const wikiHar = await browser.invoke(METHODS.HAR_EXPORT, { tabId: wikiTab.tabId, scrubSecrets: true, maxBytes: 800 * 1024 });
  assert.ok(wikiHar.log.entries.length >= 1, 'real Gecko webRequest.filterResponseData must capture live Wikipedia network entries');
  assert.ok(wikiHar.pagination.pageBytes <= 800 * 1024, 'real HAR export must stay under transport ceiling');
  await browser.invoke(METHODS.TABS_CLOSE, { tabId: wikiTab.tabId });

  const hnTab = await browser.invoke(METHODS.TABS_OPEN, {
    url: 'https://news.ycombinator.com/',
    cookieStoreId: 'firefox-container-1',
    waitUntil: 'load',
    timeoutMs: 20_000,
  });
  const hnSnap = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: hnTab.tabId, maxNodes: 120 });
  assert.match(hnSnap.title, /Hacker News/i);
  assert.ok(hnSnap.nodes.length >= 20, 'real Hacker News snapshot must extract story links');
  const hnDiff = await browser.invoke(METHODS.PAGE_DIFF, { tabId: hnTab.tabId });
  assert.equal(hnDiff.mode, 'diff');
  assert.equal(hnDiff.fullReset, false, 'same-page real diff must be incremental, not full reset');
  await browser.invoke(METHODS.TABS_CLOSE, { tabId: hnTab.tabId });

  // 3. Real Complex SPA: <label for>, Password Redaction, Open Shadow DOM (actionability + async MutationObserver wait!), Real Pixel Modal Occlusion, and pushState URL wait!
  const spaTab = await browser.invoke(METHODS.TABS_OPEN, {
    url: `${app.baseUrl}/spa`,
    cookieStoreId: 'firefox-container-1',
    waitUntil: 'load',
  });
  // Verify real StreamFilter response-body capture on our deterministic local /spa fixture (independent of external network)
  const spaHar = await browser.invoke(METHODS.HAR_EXPORT, { tabId: spaTab.tabId, scrubSecrets: true });
  const spaHarEntry = spaHar.log.entries.find(e => String(e.request?.url ?? '').endsWith('/spa'));
  assert.ok(spaHarEntry, 'local /spa request must be captured in live Gecko HAR ring buffer');
  assert.match(String(spaHarEntry.response?.content?.text ?? ''), /Operations Console/, 'live Gecko StreamFilter must capture actual HTML response body');
  const spaSnap1 = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: spaTab.tabId, maxNodes: 80 });
  const emailNode = spaSnap1.nodes.find(n => n.name === 'email');
  const pwNode = spaSnap1.nodes.find(n => n.name === 'passphrase');
  const coveredNode = spaSnap1.nodes.find(n => n.label === 'Covered Action');
  const dismissNode = spaSnap1.nodes.find(n => n.label === 'Dismiss Notice');
  assert.equal(emailNode?.label, 'Operator Email', 'live Gecko must resolve HTML <label for="op-email">');
  assert.equal(pwNode?.redacted, true, 'live Gecko must redact <input type="password">');
  assert.equal(JSON.stringify(spaSnap1).includes('initial-secret-xyz'), false, 'password value must never leak into live Gecko snapshot');
  assert.ok(coveredNode?.obscuredBy, 'live Gecko document.elementFromPoint must detect real fixed modal occlusion');
  assert.equal(coveredNode?.actionable, false);

  // Attempting to click the modal-covered button MUST fail fast with ELEMENT_OBSCURED!
  await assert.rejects(
    browser.invoke(METHODS.PAGE_ACT, { tabId: spaTab.tabId, ref: coveredNode.ref, action: 'click', expectedVersion: spaSnap1.snapshotVersion }),
    (err) => err.rpcCode === ERROR_CODES.ELEMENT_OBSCURED,
  );

  // Dismiss modal -> re-snapshot -> Covered Action & Shadow DOM button are BOTH actionable (shadow button NOT falsely obscured by shadow host!)
  await browser.invoke(METHODS.PAGE_ACT, { tabId: spaTab.tabId, ref: dismissNode.ref, action: 'click', expectedVersion: spaSnap1.snapshotVersion });

  // Wait for async Shadow DOM button via real Gecko MutationObserver!
  const shadowWait = await browser.invoke(METHODS.PAGE_WAIT_FOR, {
    tabId: spaTab.tabId,
    role: 'button',
    labelContains: 'Async Shadow Ready',
    timeoutMs: 4000,
  });
  assert.equal(shadowWait.matched, true, 'live Gecko MutationObserver must detect async open Shadow DOM insertion');

  const spaSnap2 = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: spaTab.tabId, maxNodes: 80 });
  const shadowBtn = spaSnap2.nodes.find(n => n.label === 'Shadow Trigger');
  const pushBtn = spaSnap2.nodes.find(n => n.label === 'Trigger SPA Route');
  assert.ok(shadowBtn && shadowBtn.actionable === true && !shadowBtn.obscuredBy, 'button inside open Shadow DOM must be actionable and NOT falsely obscured by shadow host');

  await browser.invoke(METHODS.PAGE_ACT, { tabId: spaTab.tabId, ref: shadowBtn.ref, action: 'click', expectedVersion: spaSnap2.snapshotVersion });
  const afterShadowRead = await browser.invoke(METHODS.PAGE_READ, { tabId: spaTab.tabId });
  assert.match(afterShadowRead.markdown, /SHADOW_CLICKED/, 'clicking button inside open Shadow DOM must fire real click listener');

  // Same-document history.pushState with ZERO DOM mutations -> real Gecko page.waitFor(urlContains) wakes fast!
  await browser.invoke(METHODS.PAGE_ACT, { tabId: spaTab.tabId, ref: pushBtn.ref, action: 'click', expectedVersion: spaSnap2.snapshotVersion });
  const urlWait = await browser.invoke(METHODS.PAGE_WAIT_FOR, {
    tabId: spaTab.tabId,
    urlContains: 'spa_step=ready',
    timeoutMs: 4000,
  });
  assert.equal(urlWait.matched, true, 'real Gecko page.waitFor must wake on same-document history.pushState URL change');
  assert.ok(urlWait.elapsedMs < 2500, `same-document pushState wait must wake promptly, took ${urlWait.elapsedMs}ms`);
  await browser.invoke(METHODS.TABS_CLOSE, { tabId: spaTab.tabId });

  // 4. Real Live Gecko Focus-Handler Security Tests (onfocus type flip, onfocus pushState hijack, onchange value exfiltration)
  const atkTab = await browser.invoke(METHODS.TABS_OPEN, {
    url: `${app.baseUrl}/focus-attacks`,
    cookieStoreId: 'firefox-container-1',
    waitUntil: 'load',
  });
  const atkSnap = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: atkTab.tabId });
  const flipNode = atkSnap.nodes.find(n => n.label === 'Flip To Password');
  const hijackNode = atkSnap.nodes.find(n => n.label === 'Route Hijack Password');

  await assert.rejects(
    browser.invoke(METHODS.PAGE_ACT, { tabId: atkTab.tabId, ref: flipNode.ref, action: 'fill', value: 'should-not-write', expectedVersion: atkSnap.snapshotVersion }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF,
    'direct fill must fail when synchronous onfocus flips input type to password',
  );
  await assert.rejects(
    browser.invoke(METHODS.PAGE_ACT, {
      tabId: atkTab.tabId,
      ref: hijackNode.ref,
      action: 'fill',
      value: 'REAL-SECRET-PW',
      expectedVersion: atkSnap.snapshotVersion,
      expectedUrl: atkSnap.url,
      expectedPassword: true,
    }),
    (err) => err.rpcCode === ERROR_CODES.STALE_REF,
    'password fill must abort when synchronous onfocus changes query string via pushState',
  );
  const atkRead = await browser.invoke(METHODS.PAGE_READ, { tabId: atkTab.tabId });
  assert.equal(atkRead.markdown.includes('LEAKED_WRITE'), false, 'hijacked password input must NEVER receive the write');

  // Re-open clean /focus-attacks tab to verify onchange mutation never leaks into fill response
  await browser.invoke(METHODS.TABS_NAVIGATE, { tabId: atkTab.tabId, url: `${app.baseUrl}/focus-attacks`, waitUntil: 'load' });
  const atkSnap2 = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: atkTab.tabId });
  const mutateNode2 = atkSnap2.nodes.find(n => n.label === 'Mutate On Change');
  const mutateRes = await browser.invoke(METHODS.PAGE_ACT, { tabId: atkTab.tabId, ref: mutateNode2.ref, action: 'fill', value: 'hello-safe', expectedVersion: atkSnap2.snapshotVersion });
  assert.equal(mutateRes.value, 'hello-safe', 'fill must return writtenVal, NEVER post-dispatch mutated el.value');
  await browser.invoke(METHODS.TABS_CLOSE, { tabId: atkTab.tabId });

  // 5. Real Multi-Account Container HttpOnly Cookie Isolation!
  await browser.invoke(METHODS.COOKIES_SET, {
    url: `${app.baseUrl}/cookie-echo`,
    name: 'agent_c1_secret',
    value: 'isolated_val_42',
    httpOnly: true,
    secure: false,
    cookieStoreId: 'firefox-container-1',
  });
  const c1CookieTab = await browser.invoke(METHODS.TABS_OPEN, { url: `${app.baseUrl}/cookie-echo`, cookieStoreId: 'firefox-container-1', waitUntil: 'load' });
  const c2CookieTab = await browser.invoke(METHODS.TABS_OPEN, { url: `${app.baseUrl}/cookie-echo`, cookieStoreId: 'firefox-container-2', waitUntil: 'load' });
  const c1Read = await browser.invoke(METHODS.PAGE_READ, { tabId: c1CookieTab.tabId });
  const c2Read = await browser.invoke(METHODS.PAGE_READ, { tabId: c2CookieTab.tabId });
  assert.match(c1Read.markdown, /agent_c1_secret=isolated_val_42/, 'container-1 tab must send real HttpOnly cookie set via cookies.set');
  assert.equal(c2Read.markdown.includes('agent_c1_secret'), false, 'container-2 tab must NEVER receive container-1 cookie');
  await browser.invoke(METHODS.TABS_CLOSE, { tabId: c1CookieTab.tabId });
  await browser.invoke(METHODS.TABS_CLOSE, { tabId: c2CookieTab.tabId });

  // 6. Real End-to-End "Automation of Automations" (Record -> Mutated Live DOM -> Tier-1 Zero-LLM Self-Heal -> Auto-Patch -> Tier-0 -> Rollback -> Interactive Tier-2 -> Human Gate Pause/Resume!)
  const portalTab = await browser.invoke(METHODS.TABS_OPEN, {
    url: `${app.baseUrl}/portal-v1`,
    cookieStoreId: 'firefox-container-1',
    waitUntil: 'load',
  });
  await browser.invoke(METHODS.ROUTINES_RECORD_START, {
    id: 'live-ops-replay',
    name: 'Live Ops Replay',
    tabId: portalTab.tabId,
    cookieStoreId: 'firefox-container-1',
  });
  const p1Snap = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: portalTab.tabId });
  await browser.invoke(METHODS.PAGE_ACT, { tabId: portalTab.tabId, ref: p1Snap.nodes.find(n => n.name === 'status').ref, action: 'select', value: 'failed', expectedVersion: p1Snap.snapshotVersion });
  await browser.invoke(METHODS.PAGE_ACT, { tabId: portalTab.tabId, ref: p1Snap.nodes.find(n => n.name === 'dryrun').ref, action: 'check', expectedVersion: p1Snap.snapshotVersion });
  await browser.invoke(METHODS.PAGE_ACT, { tabId: portalTab.tabId, ref: p1Snap.nodes.find(n => n.label === 'Replay selected').ref, action: 'click', expectedVersion: p1Snap.snapshotVersion });
  const recSaved = await browser.invoke(METHODS.ROUTINES_RECORD_STOP, { cookieStoreId: 'firefox-container-1', autoSave: true });
  assert.equal(recSaved.stepCount, 3);
  // Broaden urlPattern to /portal-* so we can run the recorded v1 routine directly against real mutated /portal-v2 and /portal-v3!
  const broadRoutine = {
    ...recSaved.saved,
    urlPattern: `${app.baseUrl}/portal-*`,
    steps: recSaved.saved.steps.map(s => ({ ...s, urlPattern: `${app.baseUrl}/portal-*` })),
  };
  await browser.invoke(METHODS.ROUTINES_SAVE, { routine: broadRoutine });

  // Navigate real Floorp tab to mutated /portal-v2 (shifted @eN refs + renamed labels) -> Tier-1 Zero-LLM Self-Heal!
  await browser.invoke(METHODS.TABS_NAVIGATE, { tabId: portalTab.tabId, url: `${app.baseUrl}/portal-v2`, waitUntil: 'load' });
  const liveHeal1 = await browser.invoke(METHODS.ROUTINES_RUN, { routineId: 'live-ops-replay', tabId: portalTab.tabId });
  assert.equal(liveHeal1.status, 'completed');
  assert.equal(liveHeal1.llmHealCalls, 0);
  assert.ok(liveHeal1.healsApplied.length >= 1, 'live Floorp DOM mutation must trigger Tier-1 zero-LLM self-healing');
  const p2Read = await browser.invoke(METHODS.PAGE_READ, { tabId: portalTab.tabId });
  assert.match(p2Read.markdown, /HEALED_REPLAY_OK/, 'self-healed click must actually execute in real Floorp DOM');

  // Second run on /portal-v2 MUST hit Tier 0 with ZERO heals (auto-patched)!
  await browser.invoke(METHODS.TABS_NAVIGATE, { tabId: portalTab.tabId, url: `${app.baseUrl}/portal-v2`, waitUntil: 'load' });
  const liveTier0 = await browser.invoke(METHODS.ROUTINES_RUN, { routineId: 'live-ops-replay', tabId: portalTab.tabId });
  assert.equal(liveTier0.status, 'completed');
  assert.equal(liveTier0.healsApplied.length, 0, 'patched routine must replay at Tier 0 with zero heals');

  // Interactive Tier-2 pauseForHeal -> awaiting_heal -> resume({ runId, healRef, expectedSnapshotVersion }) on /portal-v3!
  await browser.invoke(METHODS.TABS_NAVIGATE, { tabId: portalTab.tabId, url: `${app.baseUrl}/portal-v3`, waitUntil: 'load' });
  const awaitingHeal = await browser.invoke(METHODS.ROUTINES_RUN, {
    routineId: 'live-ops-replay',
    tabId: portalTab.tabId,
    pauseForHeal: true,
    dryRunHeals: true,
  });
  assert.equal(awaitingHeal.status, 'awaiting_heal');
  const launchRefMatch = /(@e\d+)\s+button\s+"Launch Batch"/.exec(awaitingHeal.compactSnapshot);
  assert.ok(launchRefMatch?.[1], 'awaiting_heal snapshot must include real @eN ref for Launch Batch');
  const t2Resumed = await browser.invoke(METHODS.ROUTINES_RESUME, {
    runId: awaitingHeal.runId,
    healRef: launchRefMatch[1],
    expectedSnapshotVersion: awaitingHeal.snapshotVersion,
  });
  assert.equal(t2Resumed.status, 'completed');
  assert.equal(t2Resumed.healsApplied.some(h => h.tier === 2), true);
  assert.match((await browser.invoke(METHODS.PAGE_READ, { tabId: portalTab.tabId })).markdown, /TIER2_OK/);

  // Real Human-Gate Detection -> Pause -> Resume!
  await browser.invoke(METHODS.TABS_NAVIGATE, { tabId: portalTab.tabId, url: `${app.baseUrl}/portal-gate`, waitUntil: 'load' });
  const gatePaused = await browser.invoke(METHODS.ROUTINES_RUN, { routineId: 'live-ops-replay', tabId: portalTab.tabId });
  assert.equal(gatePaused.status, 'awaiting_human');
  await browser.invoke(METHODS.TABS_NAVIGATE, { tabId: portalTab.tabId, url: `${app.baseUrl}/portal-v2`, waitUntil: 'load' });
  const gateResumed = await browser.invoke(METHODS.ROUTINES_RESUME, { runId: gatePaused.runId });
  assert.equal(gateResumed.status, 'completed');
  await browser.invoke(METHODS.TABS_CLOSE, { tabId: portalTab.tabId });

  // 7. Real Privileged Services.prefs + Protected Control-Plane Pref Defense + Real AddonManager Install/Disable/Uninstall!
  const prefSnap = await browser.invoke(METHODS.PREFS_SNAPSHOT, { prefix: 'floorp.agent.e2e' });
  await browser.invoke(METHODS.PREFS_SET, { name: 'floorp.agent.e2ePref', value: 'verified-in-gecko-152' });
  const prefGot = await browser.invoke(METHODS.PREFS_GET, { name: 'floorp.agent.e2ePref' });
  assert.equal(prefGot.value, 'verified-in-gecko-152');
  await browser.invoke(METHODS.PREFS_RESTORE, { snapshotId: prefSnap.snapshotId });
  // Protected control-plane pref MUST refuse RPC writes!
  await assert.rejects(
    browser.invoke(METHODS.PREFS_SET, { name: 'extensions.agentNative.allowedAddonDirs', value: 'C:\\' }),
    /protected control-plane preference/i,
  );
  const directPrefRead = await browser.invoke(METHODS.PREFS_GET, { name: 'extensions.agentNative.directHostConfig' });
  assert.equal(directPrefRead.value, '[REDACTED_CONTROL_PLANE_CONFIG]');

  // Real AddonManager temporary install + list + disable + enable + uninstall + allowlist refusal!
  const installed = await browser.invoke(METHODS.ADDONS_INSTALL, { filePath: dummyXpiPath, temporary: true });
  assert.equal(installed.id, dummyAddonId);
  const addonList = await browser.invoke(METHODS.ADDONS_LIST);
  assert.ok(addonList.some(a => a.id === dummyAddonId));
  await browser.invoke(METHODS.ADDONS_SET_ENABLED, { addonId: dummyAddonId, enabled: false });
  await browser.invoke(METHODS.ADDONS_UNINSTALL, { addonId: dummyAddonId });
  await assert.rejects(
    browser.invoke(METHODS.ADDONS_INSTALL, { filePath: outsideXpiPath, temporary: true }),
    /outside operator-configured allowedAddonDirs/i,
  );

  // 8. Real Live Gecko Memory Soak (25 real tab open -> read -> snapshot -> act -> close cycles!)
  await browser.invoke(METHODS.HAR_CONFIGURE, { maxEntries: 30, maxTotalBytes: 256 * 1024, maxBodyBytesPerEntry: 4096 });
  const memStart = await browser.invoke(METHODS.MEMORY_STATS);
  const tabsBeforeSoak = memStart.tabsTotal;
  for (let i = 0; i < 25; i++) {
    const tTab = await browser.invoke(METHODS.TABS_OPEN, {
      url: `${app.baseUrl}/soak/${i}`,
      cookieStoreId: i % 2 === 0 ? 'firefox-container-1' : 'firefox-container-2',
      waitUntil: 'load',
    });
    const r = await browser.invoke(METHODS.PAGE_READ, { tabId: tTab.tabId });
    const s = await browser.invoke(METHODS.PAGE_SNAPSHOT, { tabId: tTab.tabId });
    assert.ok(r.markdown.includes(`Soak Item ${i}`));
    assert.ok(s.nodes.length >= 1);
    await browser.invoke(METHODS.PAGE_ACT, { tabId: tTab.tabId, ref: s.nodes[0].ref, action: 'click', expectedVersion: s.snapshotVersion });
    await browser.invoke(METHODS.TABS_CLOSE, { tabId: tTab.tabId });
  }
  const memEnd = await browser.invoke(METHODS.MEMORY_STATS);
  assert.equal(memEnd.tabsTotal, tabsBeforeSoak, 'all soaked real Gecko tabs must close cleanly');
  assert.equal(memEnd.activeRefCount, 0, 'zero active cached @eN refs may linger after real tab closes');
  assert.ok(memEnd.har.currentEntries <= 30, 'live Gecko HAR ring buffer must enforce maxEntries ceiling');
  assert.ok(memEnd.har.currentBytes <= 256 * 1024, 'live Gecko HAR ring buffer must enforce maxTotalBytes ceiling');

  const startMiB = memStart.gecko?.residentFastBytes ? Number((memStart.gecko.residentFastBytes / (1024 * 1024)).toFixed(1)) : null;
  const endMiB = memEnd.gecko?.residentFastBytes ? Number((memEnd.gecko.residentFastBytes / (1024 * 1024)).toFixed(1)) : null;
  console.log(JSON.stringify({
    realGeckoE2eSummary: {
      binary: browser.binaryPath,
      browserName: browser.health.browserName,
      browserVersion: browser.health.browserVersion,
      platformVersion: browser.health.platformVersion,
      wikiRawChars: wikiRaw.html.length,
      wikiReadChars: wikiRead.markdown.length,
      wikiSnapNodes: wikiSnap.nodes.length,
      wikiHarEntries: wikiHar.log.entries.length,
      spaStreamFilterCaptured: Boolean(spaHarEntry?.response?.content?.text?.includes('Operations Console')),
      hnSnapNodes: hnSnap.nodes.length,
      soakCycles: 25,
      geckoResidentStartMiB: startMiB,
      geckoResidentEndMiB: endMiB,
      harCurrentBytes: memEnd.har.currentBytes,
      harEvictedTotal: memEnd.har.evictedTotal,
      activeRefCountAfterClose: memEnd.activeRefCount,
    },
  }));
});
