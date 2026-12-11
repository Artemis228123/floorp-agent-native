import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

test('Privileged Floorp/Gecko add-on manifest, Experiment schema, API, actors, and launchers satisfy structural and safety invariants', () => {
  const manifest = JSON.parse(readFileSync(path.join(ROOT, 'addon', 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 2);
  assert.equal(manifest.browser_specific_settings.gecko.id, 'agent-native@floorp.local');
  for (const perm of ['tabs', 'cookies', 'contextualIdentities', 'nativeMessaging', 'webRequest', 'webRequestBlocking', 'webNavigation']) {
    assert.ok(manifest.permissions.includes(perm), `missing permission ${perm}`);
  }
  // Least-privilege manifest cleanup: unused management & storage perms must be absent
  assert.equal(manifest.permissions.includes('management'), false, 'unused management permission must be omitted');
  assert.equal(manifest.permissions.includes('storage'), false, 'unused storage permission must be omitted');
  assert.equal(manifest.experiment_apis.agentNative.schema, 'experiment/schema.json');

  // Cross-platform launchers exist, and bin/native-host.sh has executable mode 100755 in Git index
  assert.equal(existsSync(path.join(ROOT, 'bin', 'native-host.cmd')), true);
  assert.equal(existsSync(path.join(ROOT, 'bin', 'native-host.sh')), true);
  const gitMode = execFileSync('git', ['ls-files', '-s', 'bin/native-host.sh'], { cwd: ROOT, encoding: 'utf8' }).trim();
  assert.match(gitMode, /^100755\b/, `bin/native-host.sh must be committed with executable mode 100755, got: ${gitMode}`);

  const schema = JSON.parse(readFileSync(path.join(ROOT, 'addon', 'experiment', 'schema.json'), 'utf8'));
  const declaredFns = schema[0].functions.map(f => f.name);
  const declaredEvents = (schema[0].events ?? []).map(e => e.name);
  const apiSource = readFileSync(path.join(ROOT, 'addon', 'experiment', 'api.js'), 'utf8');
  for (const fn of declaredFns) {
    assert.match(apiSource, new RegExp(`\\b${fn}\\s*:`), `api.js missing schema function ${fn}`);
  }
  for (const ev of declaredEvents) {
    assert.match(apiSource, new RegExp(`\\b${ev}\\s*:`), `api.js missing schema event ${ev}`);
  }
  assert.match(apiSource, /resource:\/\/floorp-agent-native\//, 'api.js must register resource:// substitution for Fission child actors');
  assert.match(apiSource, /safeForUntrustedWebProcess:\s*true/, 'api.js must set safeForUntrustedWebProcess: true for Gecko 152+ Fission webIsolated container tabs');
  assert.match(apiSource, /ExtensionError/, 'api.js must wrap chrome errors in ExtensionError so Gecko does not mask messages');
  assert.match(apiSource, /encodeUtf8Bytes/, 'api.js must provide sandbox-safe UTF-8 encoding (Cu.Sandbox lacks global TextEncoder)');
  assert.match(apiSource, /PROTECTED_PREF_PREFIX\s*=\s*'extensions\.agentNative\.'/, 'api.js must protect extensions.agentNative.* prefs from RPC writes');
  assert.match(apiSource, /\[REDACTED_CONTROL_PLANE_CONFIG\]/, 'api.js must redact directHostConfig from pref reads');
  assert.match(apiSource, /Subprocess\.call/, 'api.js must support zero-registry direct native host via Subprocess.sys.mjs');
  assert.match(apiSource, /MAX_DIRECT_QUEUE_BYTES/, 'api.js must enforce bounded direct-host write queue bytes and backpressure');
  assert.match(apiSource, /#directConnectSeq/, 'api.js must guard connectDirectHost against concurrent spawn races');
  assert.match(apiSource, /raw\.startsWith\('\['\)/, 'api.js must parse JSON-array allowedAddonDirs safely');
  assert.match(apiSource, /getBrowserInfo\s*:/, 'api.js must expose getBrowserInfo with product, version, and launchNonce');
  assert.match(apiSource, /onShutdown\(\)/, 'api.js must clean up window actors and resource substitution onShutdown');
  assert.match(apiSource, /unregisterWindowActor/, 'api.js must unregister window actors');
  assert.match(apiSource, /Services\.prefs/, 'api.js must expose native Services.prefs');
  assert.match(apiSource, /prefHasUserValue/, 'api.js must expose prefHasUserValue for clean default restore');
  assert.match(apiSource, /prefIsLocked/, 'api.js must check prefIsLocked');
  assert.match(apiSource, /AddonManager/, 'api.js must expose native AddonManager');
  assert.match(apiSource, /validateAddonInstallPath/, 'api.js must validate addon install paths');
  assert.match(apiSource, /allowedAddonDirs/, 'api.js must enforce allowlisted addon dirs');
  assert.match(apiSource, /ALLOWED_UPLOAD_DIRS_PREF\s*=\s*'extensions\.agentNative\.allowedUploadDirs'/, 'api.js must enforce allowlisted upload dirs');
  assert.match(apiSource, /validateUploadFilePath/, 'api.js must validate upload file paths against allowedUploadDirs without symlinks');
  assert.match(apiSource, /uploadFilesToTab\s*:/, 'api.js must expose uploadFilesToTab');
  assert.match(apiSource, /Services\.appinfo\?\.OS\s*\?\?\s*''\)\s*===\s*'WINNT'/, 'api.js must preserve exact case and literal backslashes on all non-Windows filesystems including Darwin');
  assert.match(apiSource, /Refusing to disable active agent-native/, 'api.js must prevent self-lockout disable');

  const childActor = readFileSync(path.join(ROOT, 'addon', 'actors', 'AgentNativeChild.sys.mjs'), 'utf8');
  assert.match(childActor, /new WeakRef\(/, 'child actor must store WeakRef DOM handles so detached nodes GC cleanly');
  assert.match(childActor, /Cu\.cloneInto/, 'child actor must use Cu.cloneInto for Xray content event construction');
  assert.match(childActor, /return 2;.*FILTER_REJECT/, 'TreeWalker filter must use FILTER_REJECT (2) to prune script/style subtrees');
  assert.match(childActor, /baseVal/, 'child actor must handle SVGAnimatedString href.baseVal');
  assert.match(childActor, /password:redacted/, 'child actor must redact password input values');
  assert.match(childActor, /function collectBoundedText/, 'child actor must use iterative node-budgeted text extraction');
  assert.match(childActor, /substringData/, 'child actor must read bounded text slices via Text.substringData()');
  const childNoComments = childActor.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(childNoComments, /\.textContent\b|\.nodeValue\b|' '\.repeat\(|querySelectorAll\?\.\('h1, h2'\)|Array\.from\(node\.children/, 'child actor must not materialize unbounded DOM textContent, nodeValue, children arrays, or heading arrays');
  assert.match(childActor, /Action "select" requires a <select>\/combobox control/, 'child actor must restrict select action to selection controls');
  assert.match(childActor, /pagehide/, 'child actor must clear refs on pagehide');
  assert.match(childActor, /didDestroy\(\)/, 'child actor must clean up on didDestroy');
  assert.match(childActor, /AbortController/, 'child actor must manage listener lifecycle via AbortController');
  assert.match(childActor, /shadowRoot/, 'child actor must support bounded open shadow DOM traversal');
  assert.match(childActor, /topEl\.shadowRoot\.elementFromPoint/, 'child actor must pierce open shadow roots during elementFromPoint actionability checks');
  assert.match(childActor, /#computeAccessibleLabel/, 'child actor must compute accessible labels across aria-labelledby and HTML <label for>');
  assert.match(childActor, /el\.labels/, 'child actor must resolve HTML <label for> associations');
  assert.match(childActor, /const focusTarget = \(\) =>/, 'child actor must dispatch synthetic focus/focusin in unfocused background Gecko tabs');
  assert.match(childActor, /headings,/, 'child actor snapshot must include bounded headings for self-healing parity');
  assert.match(childActor, /AgentNative:WaitFor/, 'child actor must support event-driven AgentNative:WaitFor');
  assert.match(childActor, /resource:\/\/gre\/modules\/Timer\.sys\.mjs/, 'child actor waitFor must use privileged Timer.sys.mjs instead of content win.setTimeout');
  assert.match(childActor, /clearInterval, clearTimeout, setInterval, setTimeout/, 'child actor waitFor must import privileged interval + timeout timers');
  assert.match(childActor, /hashchange/, 'child actor waitFor must listen for same-document hashchange events');
  assert.match(childActor, /popstate/, 'child actor waitFor must listen for same-document popstate events');
  assert.match(childActor, /textBudget/, 'child actor waitFor must isolate text and element traversal budgets');
  assert.match(childActor, /elemBudget/, 'child actor waitFor must isolate element traversal budget');
  assert.match(childActor, /verifyActionInvariants/, 'child actor page.act must revalidate origin, route, and password parity after focus()');
  assert.match(childActor, /canonicalFullUrl/, 'child actor page.act must compare full canonical URL including query and hash');
  assert.match(childActor, /effectiveExpectedPassword/, 'child actor page.act must pin initial password parity for direct calls too');
  assert.match(childActor, /checkSelectControl/, 'child actor page.act must recheck select control compatibility after focus()');
  assert.match(childActor, /value: writtenVal/, 'child actor fill/select must return writtenVal rather than post-dispatch live el.value');
  assert.match(childActor, /Cu\.exportFunction/, 'child actor waitFor must export MutationObserver callback across Xray via Cu.exportFunction');
  assert.match(childActor, /catch \(xrayErr\)/, 'child actor waitFor must catch Cu.exportFunction errors and clean up listeners');
  assert.match(childActor, /doc\.documentElement \?\? doc\.body/, 'child actor waitFor must observe doc.documentElement for early DOM readiness');
  assert.match(childActor, /MAX_WAIT_OBSERVERS/, 'child actor waitFor must cap Shadow DOM MutationObservers');
  assert.match(childActor, /MutationObserver/, 'child actor waitFor must use MutationObserver with disconnect cleanup');
  assert.match(childActor, /obs\.disconnect\(\)/, 'child actor waitFor must disconnect all MutationObservers on finish/abort');
  assert.match(childActor, /catch \(obsErr\)/, 'child actor waitFor must catch observe() exceptions and clean up listeners');
  assert.match(childActor, /navigated:\s*true/, 'child actor waitFor must tag pagehide/abort transitions with navigated: true for cross-document retries');
  assert.match(childActor, /AgentNative:Upload/, 'child actor must handle Fission-safe AgentNative:Upload via DataTransfer');
  assert.match(childActor, /AgentNative:ViewportMetrics/, 'child actor must expose ViewportMetrics for bounded fullPage screenshots');
  assert.match(childActor, /wrapReflectors:\s*true/, 'child actor HTML5 DragEvent must clone init dict with wrapReflectors: true for DataTransfer');
  assert.match(childActor, /action === 'clickAt'/, 'child actor must support coordinate clickAt');
  assert.match(childActor, /action === 'dragAndDrop'/, 'child actor must support ref and coordinate dragAndDrop');

  const bgSource = readFileSync(path.join(ROOT, 'addon', 'background.js'), 'utf8');
  assert.match(bgSource, /onHeadersReceived\.addListener/, 'background.js must attach StreamFilter in onHeadersReceived for non-3xx textual bodies');
  assert.match(bgSource, /filterResponseData/, 'background.js must stream response bodies via filterResponseData');
  assert.match(bgSource, /filter\.disconnect\(\)/, 'background.js must disconnect StreamFilter once cap reached or evicted');
  assert.match(bgSource, /webNavigation\.onCommitted/, 'background.js must clear cached tab snapshot on navigation commit');
  assert.match(bgSource, /MAX_REPLY_BYTES/, 'background.js must guard serialized replies under Native Messaging 1 MiB limit');
  assert.match(bgSource, /safePostReply/, 'background.js must bind replies to the originating port instance');
  assert.match(bgSource, /computeLiveDiff/, 'background.js must support live page.diff');
  assert.match(bgSource, /const stableKey =/, 'background.js computeLiveDiff must match by stableKey + reindexed');
  assert.match(bgSource, /tokenSavingsVsFull/, 'background.js computeLiveDiff must emit tokenSavingsVsFull parity');
  assert.match(bgSource, /fixedMarker/, 'background.js har.export must bound full serialized page with fixed truncation marker');
  assert.match(bgSource, /function truncateUtf8Safe/, 'background.js har.export must use codepoint-safe UTF-8 truncation');
  assert.match(bgSource, /filterCompletedCleanly/, 'background.js HAR finalization must track clean filter EOF explicitly');
  assert.match(bgSource, /filterSkipped/, 'background.js HAR finalization must track skipped captures explicitly');
  assert.match(bgSource, /filterAttachFailed/, 'background.js HAR finalization must track filter attachment failures explicitly');
  assert.match(bgSource, /filterErrored/, 'background.js HAR finalization must track filter errors explicitly');
  assert.match(bgSource, /filterTimedOut/, 'background.js HAR finalization must track timeout finalization explicitly');
  assert.match(bgSource, /\/\^\\d\+\$\/\.test\(trimmedCl\)/, 'background.js Content-Length parser must require strict decimal digits');
  assert.match(bgSource, /_sizeUnknown/, 'background.js HAR finalization must report unknown transfer sizes explicitly');
  assert.match(bgSource, /getAllCookieStores/, 'background.js cookies.importJar must validate store existence before first cookie write');
  assert.match(bgSource, /Number\.isSafeInteger\(details\.tabId\) && details\.tabId >= 0/, 'background.js must normalize tabId on HAR ingestion');
  assert.match(bgSource, /String\(details\.cookieStoreId \?\? 'firefox-default'\)\.slice\(0, 64\)/, 'background.js must cap cookieStoreId on HAR ingestion');
  assert.match(bgSource, /function pushHarEntry\(entry\)\s*\{[^}]*Number\.isSafeInteger\(entry\._tabId\) && entry\._tabId >= 0/, 'background.js pushHarEntry must independently enforce safe non-negative tabId inside its own body');
  assert.match(bgSource, /const fixedMarker = \(entry\) => \(\{[\s\S]{0,400}Number\.isSafeInteger\(entry\._tabId\) && entry\._tabId >= 0/, 'background.js fixedMarker must independently enforce safe non-negative tabId');
  assert.doesNotMatch(bgSource, /item\.byteSize/, 'background.js har.clear must sum item.bytes (never undefined item.byteSize)');
  assert.match(bgSource, /case 'page\.peekSnapshot':[\s\S]*?unavailable: true/, 'background.js page.peekSnapshot must stay passive on cold cache');
  assert.match(bgSource, /function createTabReadyWaiter/, 'background.js must correlate per-tab HTTP load readiness');
  assert.match(bgSource, /activeNavWaiters/, 'background.js must supersede overlapping navigation waiters cleanly');
  assert.match(bgSource, /let phase = 'awaiting_start';/, 'background.js must require a fresh navigation commit for every tracked HTTP load');
  assert.match(bgSource, /webNavigation\?\.onBeforeNavigate/, 'background.js must gate commits on onBeforeNavigate for the requested navigation');
  assert.match(bgSource, /webNavigation\?\.onCompleted/, 'background.js waitForTabReady must use top-level webNavigation.onCompleted');
  assert.match(bgSource, /NS_BINDING_ABORTED/, 'background.js waitForTabReady must handle NS_BINDING_ABORTED transitions accurately');
  assert.match(bgSource, /waiter\.cancel\('update_failed'\)/, 'background.js must cancel navigation waiter if tabs.update throws');
  assert.match(bgSource, /hasDirectHostConfig/, 'background.js must auto-select direct host transport when configured');
  assert.match(bgSource, /extensions\.agentNative\./, 'background.js prefs.restore must skip protected control-plane prefs');
  assert.match(bgSource, /async function runWaitForAcrossNavigations/, 'background.js page.waitFor must follow cross-document navigations cleanly');
  assert.match(bgSource, /function waitForCrossDocumentReady/, 'background.js must wait for cross-document readiness before re-querying actors');
  assert.match(bgSource, /async function captureBoundedTabScreenshot/, 'background.js must implement bounded adaptive captureTab screenshots');
  assert.match(bgSource, /browser\.tabs\.captureTab/, 'background.js must use native Gecko browser.tabs.captureTab');
  assert.match(bgSource, /case 'page\.upload':/, 'background.js must wire allowlisted page.upload');

  const combined = `${apiSource}\n${childActor}\n${bgSource}`;
  assert.doesNotMatch(combined, /remote-debugging-port|DevToolsClient|CDPClient|solveCaptcha|bypassTurnstile/i);
  assert.doesNotMatch(combined, /\beval\s*\(/);
});
