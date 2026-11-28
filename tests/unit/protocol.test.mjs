import assert from 'node:assert/strict';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { verifySafeAncestorChain } from '../../host/ipc-server.mjs';
import {
  attachNativeMessagingStreams,
  encodeNativeMessage,
  NativeMessageDecoder,
} from '../../host/native-messaging.mjs';
import {
  ALL_CAPABILITIES,
  CAPABILITIES,
  createCapabilityPolicy,
  isPathWithinRoots,
  normalizeCookieParams,
  SAFE_DEFAULT_CAPABILITIES,
  scrubHeadersForAudit,
} from '../../protocol/capabilities.mjs';
import {
  clampFiniteInt,
  createRequest,
  ERROR_CODES,
  METHODS,
  sanitizeControlChars,
  validateIncomingRequest,
} from '../../protocol/schema.mjs';

test('Native Messaging 4-byte LE framing handles split chunks, coalesced frames, corrupt JSON recovery, and concurrent non-blocking dispatch', async () => {
  const m1 = createRequest(1, METHODS.HEALTH);
  const m2 = createRequest(2, METHODS.TABS_LIST);
  const combined = Buffer.concat([encodeNativeMessage(m1), encodeNativeMessage(m2)]);

  const decoder = new NativeMessageDecoder(4096);
  const decoded = [];
  for (let i = 0; i < combined.length; i++) {
    decoded.push(...decoder.push(combined.subarray(i, i + 1)));
  }
  assert.equal(decoded.length, 2);
  assert.deepEqual(decoded[0], m1);
  assert.deepEqual(decoded[1], m2);
  assert.equal(decoder.bufferedBytes, 0, 'consumed buffer must be released immediately');

  // Oversized frame rejection
  assert.throws(() => encodeNativeMessage({ blob: 'x'.repeat(200) }, 64), RangeError);
  const badHeader = Buffer.alloc(4);
  badHeader.writeUInt32LE(999_999, 0);
  assert.throws(() => decoder.push(badHeader), RangeError);
  assert.equal(decoder.bufferedBytes, 0, 'error resets buffer so invalid bytes never linger');

  // Corrupt JSON payload MUST be consumed before throwing so the next valid frame succeeds cleanly!
  const corruptPayload = Buffer.from('{bad json', 'utf8');
  const corruptFrame = Buffer.alloc(4 + corruptPayload.length);
  corruptFrame.writeUInt32LE(corruptPayload.length, 0);
  corruptPayload.copy(corruptFrame, 4);
  assert.throws(() => decoder.push(corruptFrame), SyntaxError);
  assert.equal(decoder.bufferedBytes, 0, 'corrupt JSON frame must be dropped cleanly from buffer');
  const afterCorrupt = decoder.push(encodeNativeMessage(m1));
  assert.equal(afterCorrupt.length, 1);
  assert.deepEqual(afterCorrupt[0], m1);

  // Coalesced [valid1, corruptJson, valid2] in ONE chunk MUST deliver BOTH valid frames without loss or stall!
  const mixedIn = new PassThrough();
  const mixedOut = new PassThrough();
  const frameErrors = [];
  const receivedIds = [];
  const mixedBridge = attachNativeMessagingStreams(
    mixedIn,
    mixedOut,
    (msg) => {
      receivedIds.push(msg.id);
      return { jsonrpc: '2.0', id: msg.id, result: 'ok' };
    },
    { onError: (err) => frameErrors.push(err) },
  );
  const mixedReplies = await new Promise((resolve) => {
    const outDec2 = new NativeMessageDecoder();
    const out = [];
    mixedOut.on('data', (chunk) => {
      for (const f of outDec2.push(chunk)) {
        out.push(f);
        if (out.length === 2) resolve(out);
      }
    });
    mixedIn.write(Buffer.concat([
      encodeNativeMessage(createRequest('before', METHODS.HEALTH)),
      corruptFrame,
      encodeNativeMessage(createRequest('after', METHODS.TABS_LIST)),
    ]));
  });
  mixedBridge.detach();
  assert.equal(frameErrors.length, 1);
  assert.equal(frameErrors[0].malformedJsonFrame, true);
  assert.deepEqual(receivedIds, ['before', 'after']);
  assert.equal(mixedReplies.length, 2);

  // Concurrent non-blocking dispatch: a slow first frame must NOT block a coalesced second frame!
  const inStream = new PassThrough();
  const outStream = new PassThrough();
  let releaseFirst;
  let firstActive = false;
  let secondRanWhileFirstBlocked = false;
  const firstPending = new Promise((r) => { releaseFirst = r; });
  const bridge = attachNativeMessagingStreams(inStream, outStream, async (msg) => {
    if (msg.id === 'slow') {
      firstActive = true;
      await firstPending;
      firstActive = false;
      return { jsonrpc: '2.0', id: 'slow', result: 'slow-done' };
    }
    secondRanWhileFirstBlocked = firstActive;
    releaseFirst();
    return { jsonrpc: '2.0', id: 'fast', result: 'fast-done' };
  });

  const outDec = new NativeMessageDecoder();
  const replies = await new Promise((resolve) => {
    const out = [];
    outStream.on('data', (chunk) => {
      for (const frame of outDec.push(chunk)) {
        out.push(frame);
        if (out.length === 2) resolve(out);
      }
    });
    inStream.write(Buffer.concat([
      encodeNativeMessage({ jsonrpc: '2.0', id: 'slow', method: METHODS.AGENT_RUN }),
      encodeNativeMessage({ jsonrpc: '2.0', id: 'fast', method: METHODS.HEALTH }),
    ]));
  });
  bridge.detach();
  assert.equal(replies.length, 2);
  assert.equal(secondRanWhileFirstBlocked, true, 'second coalesced frame must execute concurrently while first frame awaits');
});

test('clampFiniteInt rejects NaN, Infinity, strings, null, and booleans instead of bypassing numeric ceilings', () => {
  assert.equal(clampFiniteInt(undefined, 100, 10, 500, 'x'), 100);
  assert.equal(clampFiniteInt(250, 100, 10, 500, 'x'), 250);
  assert.equal(clampFiniteInt(9999, 100, 10, 500, 'x'), 500);
  assert.equal(clampFiniteInt(2, 100, 10, 500, 'x'), 10);
  for (const bad of [NaN, Infinity, -Infinity, 'abc', '', 'NaN', null, true, false, {}]) {
    assert.throws(() => clampFiniteInt(bad, 100, 10, 500, 'limit'), TypeError, `Expected TypeError for ${String(bad)}`);
  }
});

test('JSON-RPC request validation and least-privilege capability policy enforce boundaries', () => {
  const ok = validateIncomingRequest(createRequest(7, METHODS.PREFS_GET, { name: 'a.b' }));
  assert.equal(ok.ok, true);
  assert.equal(validateIncomingRequest({ jsonrpc: '2.0', method: 'evil.eval' }).code, ERROR_CODES.METHOD_NOT_FOUND);
  assert.equal(validateIncomingRequest({ jsonrpc: '1.0', method: METHODS.HEALTH }).code, ERROR_CODES.INVALID_REQUEST);

  // Least-privilege default denies privileged prefs writes, addon installs, and cookies
  const safeDefault = createCapabilityPolicy(SAFE_DEFAULT_CAPABILITIES);
  assert.equal(safeDefault.canInvoke(METHODS.PAGE_READ).allowed, true);
  assert.equal(safeDefault.canInvoke(METHODS.PREFS_GET).allowed, true);
  assert.equal(safeDefault.canInvoke(METHODS.ADDONS_LIST).allowed, true);
  assert.equal(safeDefault.canInvoke(METHODS.PREFS_SET).allowed, false);
  assert.equal(safeDefault.canInvoke(METHODS.ADDONS_INSTALL).allowed, false);
  assert.equal(safeDefault.canInvoke(METHODS.COOKIES_LIST).allowed, false);

  // Container-scoped policy checks cookieStoreId, importJar items, and blocks unscoped har.clear
  const policy = createCapabilityPolicy(ALL_CAPABILITIES, {
    readOnlyPrefs: true,
    allowedContainerIds: ['firefox-container-1'],
  });
  assert.equal(policy.canInvoke(METHODS.PAGE_READ).allowed, true);
  assert.equal(policy.canInvoke(METHODS.PREFS_GET).allowed, true);
  assert.equal(policy.canInvoke(METHODS.PREFS_SET).allowed, false);
  assert.equal(policy.canInvoke(METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-container-1' }).allowed, true);
  assert.equal(policy.canInvoke(METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-container-2' }).allowed, false);
  assert.equal(policy.canInvoke(METHODS.COOKIES_IMPORT_JAR, {
    cookies: [{ name: 'a', value: '1', domain: 'x.test', cookieStoreId: 'firefox-container-2' }],
  }).allowed, false, 'importJar must reject per-cookie disallowed container');
  // storeId alias MUST be normalized & checked identically to cookieStoreId
  assert.equal(policy.canInvoke(METHODS.COOKIES_SET, {
    name: 'a', value: '1', domain: 'x.test', storeId: 'firefox-container-2',
  }).allowed, false, 'storeId alias pointing to disallowed container must be denied');
  assert.equal(policy.canInvoke(METHODS.COOKIES_SET, {
    name: 'a', value: '1', domain: 'x.test', cookieStoreId: 'firefox-container-1', storeId: 'firefox-container-2',
  }).allowed, false, 'conflicting cookieStoreId and storeId must be rejected');
  assert.equal(policy.canInvoke(METHODS.COOKIES_IMPORT_JAR, {
    cookies: [{ name: 'a', value: '1', domain: 'x.test', storeId: 'firefox-container-2' }],
  }).allowed, false, 'importJar item storeId alias to disallowed container must be denied');
  const normSet = normalizeCookieParams(METHODS.COOKIES_SET, { name: 'a', value: '1', storeId: 'firefox-container-1' });
  assert.equal(normSet.cookieStoreId, 'firefox-container-1');
  assert.equal('storeId' in normSet, false, 'normalized cookie params must drop storeId alias');

  // Native filesystem containment checks:
  //  - Reject case-distinct sibling on BOTH Linux AND Darwin (case-sensitive APFS volumes!)
  //  - Preserve literal backslashes on POSIX (sibling `/trusted\evil.xpi` is NOT inside `/trusted`)
  //  - Fold case & normalize slashes on Windows
  assert.equal(isPathWithinRoots('/Trusted/evil.xpi', ['/trusted'], 'linux'), false);
  assert.equal(isPathWithinRoots('/Trusted/evil.xpi', ['/trusted'], 'darwin'), false);
  assert.equal(isPathWithinRoots('/trusted\\evil.xpi', ['/trusted'], 'linux'), false);
  assert.equal(isPathWithinRoots('/trusted\\evil.xpi', ['/trusted'], 'darwin'), false);
  assert.equal(isPathWithinRoots('/trusted/ok.xpi', ['/trusted'], 'linux'), true);
  assert.equal(isPathWithinRoots('C:\\Trusted\\ok.xpi', ['c:/trusted'], 'win32'), true);
  assert.equal(isPathWithinRoots('C:\\TrustedSibling\\evil.xpi', ['C:\\Trusted'], 'win32'), false);

  assert.equal(policy.canInvoke(METHODS.HAR_CLEAR, {}).allowed, false, 'unscoped har.clear must be denied inside container scope');
  assert.equal(policy.canInvoke(METHODS.HAR_CLEAR, { cookieStoreId: 'firefox-container-1' }).allowed, true);
});

test('control-char sanitization and header audit scrubbing strip dangerous tokens', () => {
  assert.equal(sanitizeControlChars('ok\x1b[31mred\x00\nline'), 'ok[31mred\nline');
  const scrubbed = scrubHeadersForAudit([
    { name: 'Authorization', value: 'secret-placeholder-123' },
    { name: 'Content-Type', value: 'application/json' },
  ]);
  assert.match(scrubbed[0].value, /^\[REDACTED:\d+B\]$/);
  assert.equal(scrubbed[1].value, 'application/json');
});

test('verifySafeAncestorChain rejects root-owned symlinks whose target path traverses an unsafe intermediate parent', () => {
  const mkStat = ({ uid = 0, mode = 0o755, dir = true, symlink = false }) => ({
    uid,
    mode,
    isDirectory: () => dir,
    isSymbolicLink: () => symlink,
  });

  // /safe/link (root-owned symlink) -> /writable-intermediate/ok-target (0755)
  // where /writable-intermediate is group-writable 0775 without sticky bit -> MUST reject!
  const lstats = {
    '/': mkStat({ uid: 0, mode: 0o755 }),
    '/safe': mkStat({ uid: 0, mode: 0o755 }),
    '/safe/link': mkStat({ uid: 0, mode: 0o777, dir: false, symlink: true }),
    '/writable-intermediate': mkStat({ uid: 0, mode: 0o775 }),
    '/writable-intermediate/ok-target': mkStat({ uid: 1000, mode: 0o755 }),
  };
  const stats = {
    ...lstats,
    '/safe/link': mkStat({ uid: 1000, mode: 0o755 }),
  };
  const getOrThrow = (map) => (p) => {
    if (!map[p]) {
      const e = new Error(`ENOENT: ${p}`);
      e.code = 'ENOENT';
      throw e;
    }
    return map[p];
  };
  assert.throws(
    () => verifySafeAncestorChain('/safe/link/sockdir', {
      uid: 1000,
      pathApi: path.posix,
      lstatSync: getOrThrow(lstats),
      statSync: getOrThrow(stats),
      readlinkSync: () => '/writable-intermediate/ok-target',
    }),
    /group\/world-writable without sticky bit/i,
  );

  // Root-owned symlink with raw `..` target `/unsafe-mid/../safe-final`:
  // MUST traverse and reject `/unsafe-mid` (0775) BEFORE applying `..`!
  const dotdotLstats = {
    '/': mkStat({ uid: 0, mode: 0o755 }),
    '/safe': mkStat({ uid: 0, mode: 0o755 }),
    '/safe/link': mkStat({ uid: 0, mode: 0o777, dir: false, symlink: true }),
    '/unsafe-mid': mkStat({ uid: 0, mode: 0o775 }),
    '/safe-final': mkStat({ uid: 1000, mode: 0o755 }),
  };
  assert.throws(
    () => verifySafeAncestorChain('/safe/link/sockdir', {
      uid: 1000,
      pathApi: path.posix,
      lstatSync: getOrThrow(dotdotLstats),
      readlinkSync: () => '/unsafe-mid/../safe-final',
    }),
    /group\/world-writable without sticky bit/i,
  );

  // When every intermediate component along the symlink target is root/owner 0755 -> passes cleanly
  const safeLstats = {
    ...lstats,
    '/writable-intermediate': mkStat({ uid: 0, mode: 0o755 }),
  };
  verifySafeAncestorChain('/safe/link/sockdir', {
    uid: 1000,
    pathApi: path.posix,
    lstatSync: getOrThrow(safeLstats),
    readlinkSync: () => '/writable-intermediate/ok-target',
  });
});
