import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

test('Privileged Floorp/Gecko add-on manifest, Experiment schema, API, and actors satisfy structural and safety invariants', () => {
  const manifest = JSON.parse(readFileSync(path.join(ROOT, 'addon', 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 2);
  assert.equal(manifest.browser_specific_settings.gecko.id, 'agent-native@floorp.local');
  for (const perm of ['tabs', 'cookies', 'contextualIdentities', 'nativeMessaging', 'webRequest']) {
    assert.ok(manifest.permissions.includes(perm), `missing permission ${perm}`);
  }
  assert.equal(manifest.experiment_apis.agentNative.schema, 'experiment/schema.json');

  const schema = JSON.parse(readFileSync(path.join(ROOT, 'addon', 'experiment', 'schema.json'), 'utf8'));
  const declaredFns = schema[0].functions.map(f => f.name);
  const apiSource = readFileSync(path.join(ROOT, 'addon', 'experiment', 'api.js'), 'utf8');
  for (const fn of declaredFns) {
    assert.match(apiSource, new RegExp(`\\b${fn}\\s*:`), `api.js missing schema function ${fn}`);
  }
  assert.match(apiSource, /onShutdown\(\)/, 'api.js must clean up window actors onShutdown');
  assert.match(apiSource, /unregisterWindowActor/, 'api.js must unregister window actors');
  assert.match(apiSource, /Services\.prefs/, 'api.js must expose native Services.prefs');
  assert.match(apiSource, /AddonManager/, 'api.js must expose native AddonManager');

  const childActor = readFileSync(path.join(ROOT, 'addon', 'actors', 'AgentNativeChild.sys.mjs'), 'utf8');
  assert.match(childActor, /new WeakMap\(\)/, 'child actor must use WeakMap for DOM refs');
  assert.match(childActor, /pagehide/, 'child actor must clear refs on pagehide');
  assert.match(childActor, /didDestroy\(\)/, 'child actor must clean up on didDestroy');
  assert.match(childActor, /AbortController/, 'child actor must manage listener lifecycle via AbortController');

  // Verify zero DevTools/CDP attachment and zero anti-bot/CAPTCHA solving hooks
  const bgSource = readFileSync(path.join(ROOT, 'addon', 'background.js'), 'utf8');
  const combined = `${apiSource}\n${childActor}\n${bgSource}`;
  assert.doesNotMatch(combined, /remote-debugging-port|DevToolsClient|CDPClient|solveCaptcha|bypassTurnstile/i);
  assert.doesNotMatch(combined, /\beval\s*\(/);
});
