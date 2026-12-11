import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import net from 'node:net';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { parseArgs, resolveAuthToken } from '../../bin/cli.mjs';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { defaultIpcEndpoint, sendIpcRequest, startIpcDaemon, validateAuthToken } from '../../host/ipc-server.mjs';
import {
  assertNotPrimaryProfileDir,
  buildXpiBuffer,
  cleanupLauncherResources,
  crc32,
  discoverGeckoBinaries,
  launchGeckoBrowser,
  terminateProcessGroupPosix,
} from '../../host/launcher.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy } from '../../protocol/capabilities.mjs';
import { ERROR_CODES, METHODS } from '../../protocol/schema.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

/**
 * Independent Store-mode ZIP parser verifying EOCD, central directory offsets, local file headers,
 * UTF-8 filenames, exact uncompressed/compressed sizes, stored byte payloads, and independent CRC-32.
 */
function parseAndVerifyZip(buf) {
  const eocdOff = buf.length - 22;
  assert.equal(buf.readUInt32LE(eocdOff), 0x06054b50, 'invalid EOCD signature');
  const totalEntries = buf.readUInt16LE(eocdOff + 10);
  const cdSize = buf.readUInt32LE(eocdOff + 12);
  const cdOff = buf.readUInt32LE(eocdOff + 16);
  assert.equal(cdOff + cdSize, eocdOff, 'central directory size/offset mismatch');

  const out = new Map();
  let ptr = cdOff;
  for (let i = 0; i < totalEntries; i++) {
    assert.equal(buf.readUInt32LE(ptr), 0x02014b50, `invalid CDH signature at entry ${i}`);
    const cdFlags = buf.readUInt16LE(ptr + 8);
    const cdMethod = buf.readUInt16LE(ptr + 10);
    const cdCrc = buf.readUInt32LE(ptr + 16);
    const cdComp = buf.readUInt32LE(ptr + 20);
    const cdUncomp = buf.readUInt32LE(ptr + 24);
    const cdNameLen = buf.readUInt16LE(ptr + 28);
    const cdExtraLen = buf.readUInt16LE(ptr + 30);
    const cdCommentLen = buf.readUInt16LE(ptr + 32);
    const localOff = buf.readUInt32LE(ptr + 42);
    const cdName = buf.subarray(ptr + 46, ptr + 46 + cdNameLen).toString('utf8');
    ptr += 46 + cdNameLen + cdExtraLen + cdCommentLen;

    assert.equal(cdFlags & 0x0800, 0x0800, 'UTF-8 bit must be set');
    assert.equal(cdMethod, 0, 'Store method (0) expected');
    assert.equal(cdComp, cdUncomp, 'Store compressed size must equal uncompressed size');

    assert.equal(buf.readUInt32LE(localOff), 0x04034b50, `invalid LFH signature for ${cdName}`);
    const lfCrc = buf.readUInt32LE(localOff + 14);
    const lfComp = buf.readUInt32LE(localOff + 18);
    const lfUncomp = buf.readUInt32LE(localOff + 22);
    const lfNameLen = buf.readUInt16LE(localOff + 26);
    const lfExtraLen = buf.readUInt16LE(localOff + 28);
    const lfName = buf.subarray(localOff + 30, localOff + 30 + lfNameLen).toString('utf8');
    assert.equal(lfName, cdName);
    assert.equal(lfCrc, cdCrc);
    assert.equal(lfComp, cdComp);
    assert.equal(lfUncomp, cdUncomp);

    const payloadStart = localOff + 30 + lfNameLen + lfExtraLen;
    const payload = buf.subarray(payloadStart, payloadStart + lfComp);
    assert.equal(payload.length, lfUncomp);
    // Recompute CRC independently via standard bitwise polynomial (not calling crc32 table)
    let independentCrc = 0xffffffff;
    for (const byte of payload) {
      independentCrc ^= byte;
      for (let b = 0; b < 8; b++) {
        independentCrc = (independentCrc & 1) ? (0xedb88320 ^ (independentCrc >>> 1)) : (independentCrc >>> 1);
      }
    }
    independentCrc = (independentCrc ^ 0xffffffff) >>> 0;
    assert.equal(lfCrc, independentCrc, `CRC-32 mismatch for ${cdName}`);
    assert.equal(lfCrc, crc32(payload));
    out.set(cdName, payload);
  }
  assert.equal(ptr, eocdOff, 'central directory pointer did not land exactly at EOCD');
  return out;
}

test('buildXpiBuffer produces independently verified ZIP payloads/CRCs and rejects traversal, absolute, backslash, and duplicate entries', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'xpi-unit-'));
  try {
    writeFileSync(path.join(dir, 'manifest.json'), '{"manifest_version":2,"name":"Test"}');
    const buf = buildXpiBuffer([
      { rel: 'manifest.json', data: '{"manifest_version":2,"name":"Test"}' },
      { rel: 'sub/script-utf8.js', data: 'console.log("utf8: café 🚀");' },
    ]);
    const parsed = parseAndVerifyZip(buf);
    assert.equal(parsed.size, 2);
    assert.equal(parsed.get('manifest.json').toString('utf8'), '{"manifest_version":2,"name":"Test"}');
    assert.equal(parsed.get('sub/script-utf8.js').toString('utf8'), 'console.log("utf8: café 🚀");');

    const dirParsed = parseAndVerifyZip(buildXpiBuffer(dir));
    assert.equal(dirParsed.get('manifest.json').toString('utf8'), '{"manifest_version":2,"name":"Test"}');

    // Reject unsafe archive entry names including ill-formed Unicode unpaired surrogates
    assert.throws(() => buildXpiBuffer([{ rel: '../escape.js', data: 'x' }]), /traversal/i);
    assert.throws(() => buildXpiBuffer([{ rel: '/abs/path.js', data: 'x' }]), /relative file path/i);
    assert.throws(() => buildXpiBuffer([{ rel: 'a\\b.js', data: 'x' }]), /backslashes forbidden/i);
    assert.throws(() => buildXpiBuffer([{ rel: 'dup.js', data: '1' }, { rel: 'dup.js', data: '2' }]), /Duplicate ZIP entry/i);
    assert.throws(() => buildXpiBuffer([{ rel: 'bad-\uD800.js', data: 'x' }]), /ill-formed Unicode/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('parseArgs handles --flag=false without privilege escalation and resolveAuthToken enforces env / token-file precedence', () => {
  const p1 = parseArgs(['node', 'bin/cli.mjs', 'daemon', '--allow-privileged=false', '--headless=false', '--json=0']);
  assert.equal(p1.flags['allow-privileged'], false);
  assert.equal(p1.flags.headless, false);
  assert.equal(p1.flags.json, false);

  const p2 = parseArgs(['node', 'bin/cli.mjs', 'launch', '--allow-privileged=true', '--headless=1']);
  assert.equal(p2.flags['allow-privileged'], true);
  assert.equal(p2.flags.headless, true);

  assert.throws(
    () => parseArgs(['node', 'bin/cli.mjs', 'daemon', '--allow-privileged=maybe']),
    /Invalid boolean value/i,
  );

  // resolveAuthToken reads FLOORP_AGENT_TOKEN and --token-file without putting secrets in argv
  const tmpDir = mkdtempSync(path.join(tmpdir(), 'tokfile-unit-'));
  try {
    const tf = path.join(tmpDir, 'token.txt');
    writeFileSync(tf, 'file-secret-token\n', { mode: 0o600 });
    assert.equal(resolveAuthToken({ 'token-file': tf }, {}), 'file-secret-token');
    assert.equal(resolveAuthToken({}, { FLOORP_AGENT_TOKEN: 'env-secret-token' }), 'env-secret-token');
    assert.equal(resolveAuthToken({}, {}), undefined);
    // Reject whitespace-only and untrimmed credentials consistently across validator & CLI
    assert.throws(() => validateAuthToken('   '), /non-empty token/i);
    assert.throws(() => validateAuthToken(' padded '), /non-empty token/i);
    assert.throws(() => resolveAuthToken({}, { FLOORP_AGENT_TOKEN: '   ' }), /non-empty token/i);
    assert.throws(() => resolveAuthToken({ token: ' padded ' }, {}), /non-empty token/i);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('assertNotPrimaryProfileDir blocks primary roots AND missing descendants beneath linked ancestors; symlinked profile targets are refused', async () => {
  const safeTmp = path.join(tmpdir(), 'floorp-agent-isolated-unit-test');
  assert.doesNotThrow(() => assertNotPrimaryProfileDir(safeTmp));

  const home = homedir();
  assert.throws(
    () => assertNotPrimaryProfileDir(path.join(home, '.mozilla', 'firefox', 'abc123.default-release')),
    /Refusing to launch directly inside primary browser profile root/,
  );
  assert.throws(
    () => assertNotPrimaryProfileDir(path.join(home, '.floorp', 'xyz.default')),
    /Refusing to launch directly inside primary browser profile root/,
  );
  if (process.platform === 'win32' && process.env.APPDATA) {
    assert.throws(
      () => assertNotPrimaryProfileDir(path.join(process.env.APPDATA, 'Floorp', 'Profiles', 'daily.default')),
      /Refusing to launch directly inside primary browser profile root/,
    );
    assert.throws(
      () => assertNotPrimaryProfileDir(path.join(process.env.APPDATA, 'Mozilla', 'Firefox', 'Profiles', 'daily.default')),
      /Refusing to launch directly inside primary browser profile root/,
    );
  }

  // Test symlink/junction ancestor with missing descendant + linked extensions/ and linked user.js inside a caller profile
  const work = mkdtempSync(path.join(tmpdir(), 'launcher-link-test-'));
  const fakeBin = path.join(work, process.platform === 'win32' ? 'fake.exe' : 'fake-bin');
  writeFileSync(fakeBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  try {
    const protectedTarget = process.platform === 'win32' && process.env.APPDATA
      ? path.join(process.env.APPDATA, 'Floorp', 'Profiles')
      : path.join(home, '.mozilla', 'firefox');
    if (existsSync(protectedTarget)) {
      const linkPath = path.join(work, 'linked-primary');
      let linkCreated = false;
      try {
        symlinkSync(protectedTarget, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
        linkCreated = true;
      } catch {
        // Unprivileged Windows without junction support (unlikely since junctions don't require elevation)
      }
      if (linkCreated) {
        assert.throws(
          () => assertNotPrimaryProfileDir(path.join(linkPath, 'nonexistent-child', 'sub')),
          /Refusing to launch directly inside primary browser profile root/,
        );
      }
    }

    // Linked extensions/ directory inside an explicit profileDir MUST be refused!
    const profLinkedExt = path.join(work, 'prof-linked-ext');
    const outsideDir = path.join(work, 'outside');
    mkdirSync(profLinkedExt, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    let extLinked = false;
    try {
      symlinkSync(outsideDir, path.join(profLinkedExt, 'extensions'), process.platform === 'win32' ? 'junction' : 'dir');
      extLinked = true;
    } catch {}
    if (extLinked) {
      await assert.rejects(
        launchGeckoBrowser({ binaryPath: fakeBin, profileDir: profLinkedExt, session: `link-ext-${process.pid}` }),
        /must be a real directory/i,
      );
      assert.equal(readdirSync(outsideDir).length, 0, 'launcher must NEVER write XPI into linked outside directory');
    }

    // Linked user.js inside an explicit profileDir MUST be refused without overwriting outside file!
    const profLinkedUserJs = path.join(work, 'prof-linked-userjs');
    const outsideSecretFile = path.join(work, 'outside-target.txt');
    mkdirSync(profLinkedUserJs, { recursive: true });
    writeFileSync(outsideSecretFile, 'DO_NOT_OVERWRITE');
    let fileLinked = false;
    try {
      symlinkSync(outsideSecretFile, path.join(profLinkedUserJs, 'user.js'), 'file');
      fileLinked = true;
    } catch {}
    if (fileLinked) {
      await assert.rejects(
        launchGeckoBrowser({ binaryPath: fakeBin, profileDir: profLinkedUserJs, session: `link-file-${process.pid}` }),
        /Refusing to overwrite symlink|Refusing to replace symlink/i,
      );
      assert.equal(readFileSync(outsideSecretFile, 'utf8'), 'DO_NOT_OVERWRITE', 'linked user.js target outside profile must remain untouched');
    }

    // Passing a directory as binaryPath MUST reject cleanly without unhandled error or leftover temp dirs
    await assert.rejects(
      launchGeckoBrowser({ binaryPath: work, session: `dir-bin-${process.pid}` }),
      /not a regular file/i,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('launchGeckoBrowser refuses occupied session endpoint BEFORE transmitting authToken and preserves semicolon paths as single JSON root', async () => {
  const session = `occupied-test-${process.pid}-${Date.now()}`;
  const endpoint = defaultIpcEndpoint(session);
  const observedData = [];

  // Spin up an existing server on the exact session endpoint and record EVERY byte it receives
  const rogue = net.createServer((sock) => {
    sock.on('data', (chunk) => observedData.push(chunk.toString('utf8')));
  });
  await new Promise((resolve) => rogue.listen(endpoint, resolve));

  const work = mkdtempSync(path.join(tmpdir(), 'launcher-occ-'));
  const fakeBin = path.join(work, process.platform === 'win32' ? 'fake.exe' : 'fake-bin');
  writeFileSync(fakeBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  try {
    const secretToken = 'SUPER-SECRET-NEVER-LEAK-TOKEN-999';
    await assert.rejects(
      launchGeckoBrowser({
        binaryPath: fakeBin,
        session,
        authToken: secretToken,
        startupTimeoutMs: 3000,
      }),
      /already occupied/i,
    );
    assert.equal(observedData.join('').includes(secretToken), false, 'launcher MUST NEVER transmit authToken to an already-occupied endpoint');

    // Also verify startIpcDaemon itself rejects a second daemon on the same endpoint (Windows Named Pipe + Unix)
    const runtime = new FloorpNativeRuntime();
    await assert.rejects(
      startIpcDaemon(runtime, { endpoint }),
      /occupied|EADDRINUSE/i,
    );

    // Verify a directory name containing a semicolon serializes as a single JSON array entry in user.js
    const semiDir = path.join(work, 'trusted;semi;dir');
    mkdirSync(semiDir, { recursive: true });
    const profSemi = path.join(work, 'prof-semi');
    // Launch with fakeBin (exits immediately), keepProfile so we can inspect written user.js
    await assert.rejects(
      launchGeckoBrowser({
        binaryPath: fakeBin,
        profileDir: profSemi,
        session: `semi-${process.pid}-${Date.now()}`,
        allowedAddonDirs: [semiDir],
        startupTimeoutMs: 1500,
        keepProfile: true,
      }),
    );
    const userJs = readFileSync(path.join(profSemi, 'user.js'), 'utf8');
    const match = /user_pref\("extensions\.agentNative\.allowedAddonDirs",\s*("(?:[^"\\]|\\.)*")\);/.exec(userJs);
    assert.ok(match, 'user.js must include allowedAddonDirs pref');
    const prefVal = JSON.parse(match[1]);
    const decodedRoots = JSON.parse(prefVal);
    assert.deepEqual(decodedRoots, [path.resolve(semiDir)], 'directory containing semicolons must remain exactly one JSON array root');

    // Reusing the SAME profile with empty allowedAddonDirs: [] MUST explicitly write "[]" to revoke prior roots!
    await assert.rejects(
      launchGeckoBrowser({
        binaryPath: fakeBin,
        profileDir: profSemi,
        session: `semi-revoked-${process.pid}-${Date.now()}`,
        allowedAddonDirs: [],
        startupTimeoutMs: 1500,
        keepProfile: true,
      }),
    );
    const userJsRevoked = readFileSync(path.join(profSemi, 'user.js'), 'utf8');
    const matchRevoked = /user_pref\("extensions\.agentNative\.allowedAddonDirs",\s*("(?:[^"\\]|\\.)*")\);/.exec(userJsRevoked);
    assert.ok(matchRevoked, 'empty allowedAddonDirs must still write pref into user.js');
    assert.deepEqual(JSON.parse(JSON.parse(matchRevoked[1])), [], 'empty allowedAddonDirs must explicitly write [] to revoke prior roots');

    // Whitespace-only authToken passed to launchGeckoBrowser must throw immediately
    await assert.rejects(
      launchGeckoBrowser({ binaryPath: fakeBin, authToken: '   ', session: `ws-tok-${process.pid}` }),
      /non-empty token/i,
    );
  } finally {
    await new Promise((r) => rogue.close(() => r()));
    if (process.platform !== 'win32') {
      try { rmSync(endpoint, { force: true }); } catch {}
    }
    rmSync(work, { recursive: true, force: true });
  }
});

test('discoverGeckoBinaries returns well-formed entries, CLI launch requires explicit credential, and runtime protects extensions.agentNative.* prefs', async () => {
  const found = discoverGeckoBinaries();
  assert.ok(Array.isArray(found));
  for (const item of found) {
    assert.equal(typeof item.browser, 'string');
    assert.equal(typeof item.path, 'string');
  }

  // CLI launch without FLOORP_AGENT_TOKEN or --token-file must fail fast with guidance
  const cleanEnv = { ...process.env };
  delete cleanEnv.FLOORP_AGENT_TOKEN;
  assert.throws(
    () => execFileSync(process.execPath, [path.join(ROOT, 'bin', 'cli.mjs'), 'launch', '--headless'], {
      env: cleanEnv,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }),
    /FLOORP_AGENT_TOKEN|explicit session credential/i,
  );

  const runtime = new FloorpNativeRuntime({ policy: createCapabilityPolicy(ALL_CAPABILITIES) });
  await assert.rejects(
    runtime.invoke(METHODS.PREFS_SET, { name: 'extensions.agentNative.allowedAddonDirs', value: '/tmp' }),
    /protected control-plane preference/i,
  );
  await assert.rejects(
    runtime.invoke(METHODS.PREFS_SET, { name: 'extensions.agentNative.directHostConfig', value: '{}' }),
    /protected control-plane preference/i,
  );
});

test('addon/background.js createTabReadyWaiter handles stale prior-doc DOMContentLoaded, overlapping navigations, tracked aborts, and cancel cleanup', async () => {
  const makeEvent = () => {
    const set = new Set();
    return {
      addListener(fn) { set.add(fn); },
      removeListener(fn) { set.delete(fn); },
      emit(...args) { for (const fn of [...set]) fn(...args); },
      size() { return set.size; },
    };
  };
  const mockBrowser = {
    webRequest: {
      onBeforeRequest: makeEvent(),
      onBeforeSendHeaders: makeEvent(),
      onBeforeRedirect: makeEvent(),
      onHeadersReceived: makeEvent(),
      onCompleted: makeEvent(),
      onErrorOccurred: makeEvent(),
    },
    tabs: {
      onRemoved: makeEvent(),
      onUpdated: makeEvent(),
      async get() { return { status: 'loading', url: 'https://old.example/prev' }; },
    },
    webNavigation: {
      onBeforeNavigate: makeEvent(),
      onCommitted: makeEvent(),
      onDOMContentLoaded: makeEvent(),
      onCompleted: makeEvent(),
      onErrorOccurred: makeEvent(),
    },
    runtime: {
      onMessage: makeEvent(),
      connectNative() { throw new Error('offline unit mock'); },
    },
    agentNative: {
      registerActors() { return new Promise(() => {}); }, // Prevent background reconnect loop in unit VM
      async hasDirectHostConfig() { return false; },
    },
  };

  const bgCode = readFileSync(path.join(ROOT, 'addon', 'background.js'), 'utf8');
  const sandbox = {
    browser: mockBrowser,
    TextEncoder,
    TextDecoder,
    URL,
    setTimeout: (fn, ms) => {
      const t = setTimeout(fn, ms);
      t.unref?.();
      return t;
    },
    clearTimeout,
    console: { log() {}, error() {}, warn() {} },
  };
  vm.createContext(sandbox);
  vm.runInContext(`${bgCode}\nthis.__createTabReadyWaiter = createTabReadyWaiter;`, sandbox);

  // 1. Stale prior-doc DOMContentLoaded, prior abort, AND prior non-abort error before onBeforeNavigate MUST NOT settle new nav!
  const w1 = sandbox.__createTabReadyWaiter(7, 'https://new.example/target', 'domcontentloaded', 3000, { expectNavigation: true });
  let w1Done = false;
  w1.promise.then(() => { w1Done = true; });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 7, frameId: 0, url: 'https://old.example/prev', error: 'Error code 2152398850' });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 7, frameId: 0, url: 'https://old.example/prev', error: 'NS_ERROR_UNKNOWN_HOST' });
  mockBrowser.webNavigation.onDOMContentLoaded.emit({ tabId: 7, frameId: 0, url: 'https://old.example/prev' });
  await new Promise(r => setTimeout(r, 20));
  assert.equal(w1Done, false, 'stale prior-doc DOMContentLoaded & prior errors must be ignored');

  // Now the requested navigation starts, redirects, commits, and reaches DOMContentLoaded!
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 7, frameId: 0, url: 'https://new.example/target' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 7, frameId: 0, url: 'https://new.example/redirected' });
  mockBrowser.webNavigation.onDOMContentLoaded.emit({ tabId: 7, frameId: 0, url: 'https://new.example/redirected' });
  const r1 = await w1.promise;
  assert.equal(r1.loaded, true);
  assert.equal(r1.status, 'domcontentloaded');
  assert.equal(r1.url, 'https://new.example/redirected');

  // 2. Overlapping second navigation supersedes the first immediately (including when 2nd uses waitUntil:'commit' fast path!)
  const wCommitBase = sandbox.__createTabReadyWaiter(10, 'https://site.example/slow', 'load', 3000, { expectNavigation: true });
  const wCommitFast = sandbox.__createTabReadyWaiter(10, 'https://site.example/fast', 'commit', 3000, { expectNavigation: true });
  assert.equal((await wCommitBase.promise).status, 'superseded');
  assert.equal((await wCommitFast.promise).status, 'commit');

  const wA = sandbox.__createTabReadyWaiter(8, 'https://site.example/a', 'load', 3000, { expectNavigation: true });
  const wB = sandbox.__createTabReadyWaiter(8, 'https://site.example/b', 'load', 3000, { expectNavigation: true });
  const rA = await wA.promise;
  assert.equal(rA.loaded, false);
  assert.equal(rA.status, 'superseded');
  // Abort of the active tracked navigation reports 'aborted' immediately instead of timing out!
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 8, frameId: 0, url: 'https://site.example/b' });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 8, frameId: 0, url: 'https://site.example/b', error: 'NS_BINDING_ABORTED' });
  const rB = await wB.promise;
  assert.equal(rB.loaded, false);
  assert.equal(rB.status, 'aborted');

  // 3. Explicit cancel (e.g. tabs.update threw) removes all listeners immediately
  const wC = sandbox.__createTabReadyWaiter(9, 'https://site.example/c', 'load', 3000, { expectNavigation: true });
  wC.cancel('update_failed');
  const rC = await wC.promise;
  assert.equal(rC.status, 'update_failed');
  assert.equal(mockBrowser.webNavigation.onBeforeNavigate.size(), 0);
  assert.equal(mockBrowser.webNavigation.onCompleted.size(), 0);

  // 4. Second top-level document committing before the first finishes MUST supersede (NEVER report success for doc B!)
  const wDocA = sandbox.__createTabReadyWaiter(11, 'https://site.example/doc-a', 'load', 3000);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 11, frameId: 0, url: 'https://site.example/doc-a' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 11, frameId: 0, url: 'https://site.example/doc-a', documentId: 'doc-A' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 11, frameId: 0, url: 'https://site.example/doc-b', documentId: 'doc-B' });
  mockBrowser.webNavigation.onCompleted.emit({ tabId: 11, frameId: 0, url: 'https://site.example/doc-b', documentId: 'doc-B' });
  const rDocA = await wDocA.promise;
  assert.equal(rDocA.loaded, false, 'waiter bound to doc-A must NOT report loaded:true when doc-B commits and completes');
  assert.equal(rDocA.status, 'superseded');

  // 5. Different-URL onBeforeNavigate while in 'started' supersedes cleanly (does NOT accept replacement doc!)
  const wDiff = sandbox.__createTabReadyWaiter(12, 'https://site.example/wanted', 'load', 3000);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 12, frameId: 0, url: 'https://site.example/wanted' });
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 12, frameId: 0, url: 'https://site.example/other' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 12, frameId: 0, url: 'https://site.example/other', documentId: 'doc-other' });
  mockBrowser.webNavigation.onCompleted.emit({ tabId: 12, frameId: 0, url: 'https://site.example/other', documentId: 'doc-other' });
  const rDiff = await wDiff.promise;
  assert.equal(rDiff.loaded, false);
  assert.equal(rDiff.status, 'superseded');

  // 6. about:blank commit AFTER commit supersedes cleanly (checked BEFORE filtering about:blank!),
  // while out-of-order pre-swap onBeforeNavigate / mismatched-documentId NS_BINDING_ABORTED after commit are ignored!
  const wBlank = sandbox.__createTabReadyWaiter(13, 'https://site.example/live', 'load', 3000);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 13, frameId: 0, url: 'https://site.example/live' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 13, frameId: 0, url: 'https://site.example/live', documentId: 'doc-live' });
  // Out-of-order pre-swap events from old Fission process must NOT abort/supersede committed doc-live:
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 13, frameId: 0, url: 'about:blank' });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 13, frameId: 0, url: 'https://site.example/live', documentId: 'old-pre-swap-doc', error: 'Error code 2152398850' });
  // Genuine replacement commit to about:blank DOES supersede immediately:
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 13, frameId: 0, url: 'about:blank', documentId: 'doc-blank-2' });
  assert.equal((await wBlank.promise).status, 'superseded');

  // 7. Replacement document completing BEFORE requested target URL starts is ignored (fresh-tab protection)
  const wFresh = sandbox.__createTabReadyWaiter(14, 'https://site.example/expected', 'load', 3000);
  let freshSettled = false;
  wFresh.promise.then(() => { freshSettled = true; });
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 14, frameId: 0, url: 'https://site.example/unrelated' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 14, frameId: 0, url: 'https://site.example/unrelated', documentId: 'doc-unrel' });
  mockBrowser.webNavigation.onCompleted.emit({ tabId: 14, frameId: 0, url: 'https://site.example/unrelated', documentId: 'doc-unrel' });
  await new Promise(r => setTimeout(r, 15));
  assert.equal(freshSettled, false, 'unrelated document completing before requested URL starts must not settle waiter');
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 14, frameId: 0, url: 'https://site.example/expected' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 14, frameId: 0, url: 'https://site.example/expected', documentId: 'doc-exp' });
  mockBrowser.webNavigation.onCompleted.emit({ tabId: 14, frameId: 0, url: 'https://site.example/expected', documentId: 'doc-exp' });
  const rFresh = await wFresh.promise;
  assert.equal(rFresh.loaded, true);
  assert.equal(rFresh.url, 'https://site.example/expected');

  // 8. While in 'started', about:blank in onBeforeNavigate (or onCommitted) supersedes immediately
  //    (whereas about:blank during 'awaiting_start' is ignored!)
  const wBlankStarted = sandbox.__createTabReadyWaiter(15, 'https://site.example/http-start', 'load', 3000);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 15, frameId: 0, url: 'about:blank' }); // awaiting_start -> ignored
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 15, frameId: 0, url: 'about:blank', documentId: 'init-blank' }); // awaiting_start -> ignored
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 15, frameId: 0, url: 'https://site.example/http-start' }); // -> started
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 15, frameId: 0, url: 'about:blank' }); // replacement during started -> superseded!
  assert.equal((await wBlankStarted.promise).status, 'superseded');

  const wBlankCommit = sandbox.__createTabReadyWaiter(16, 'https://site.example/http-start2', 'load', 3000);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 16, frameId: 0, url: 'https://site.example/http-start2' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 16, frameId: 0, url: 'about:blank', documentId: 'rep-blank' });
  assert.equal((await wBlankCommit.promise).status, 'superseded');
});

test('addon/background.js refuses tabs.update on blank-tracker timeout and fails closed when webNavigation events are unavailable', async () => {
  const makeEvent = () => {
    const set = new Set();
    return {
      addListener(fn) { set.add(fn); },
      removeListener(fn) { set.delete(fn); },
      emit(...args) { for (const fn of [...set]) fn(...args); },
    };
  };
  let now = 0;
  let nextTid = 1;
  const timers = new Map();
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTid++;
    timers.set(id, { fn, due: now + ms });
    return id;
  };
  const fakeClearTimeout = (id) => { timers.delete(id); };
  const advanceMs = (delta) => {
    now += delta;
    while (true) {
      const ready = [...timers.entries()].filter(([, t]) => t.due <= now).sort((a, b) => a[1].due - b[1].due);
      if (ready.length === 0) break;
      const [id, entry] = ready[0];
      timers.delete(id);
      entry.fn();
    }
  };

  let tabUpdateCalls = 0;
  const mockBrowserA = {
    webRequest: { onBeforeRequest: makeEvent(), onBeforeSendHeaders: makeEvent(), onBeforeRedirect: makeEvent(), onHeadersReceived: makeEvent(), onCompleted: makeEvent(), onErrorOccurred: makeEvent() },
    tabs: {
      onRemoved: makeEvent(),
      onUpdated: makeEvent(),
      async query() { return []; },
      async create(spec) { return { id: 42, windowId: 1, url: spec.url, cookieStoreId: 'firefox-default', active: false }; },
      async update() { tabUpdateCalls++; return { id: 42, windowId: 1, url: 'https://site.example/never', cookieStoreId: 'firefox-default', active: false }; },
      async get() { return { id: 42, windowId: 1, url: 'about:blank', cookieStoreId: 'firefox-default', active: false }; },
    },
    webNavigation: { onBeforeNavigate: makeEvent(), onCommitted: makeEvent(), onDOMContentLoaded: makeEvent(), onCompleted: makeEvent(), onErrorOccurred: makeEvent() },
    runtime: { onMessage: makeEvent(), connectNative() { throw new Error('offline'); } },
    agentNative: { registerActors() { return new Promise(() => {}); }, async hasDirectHostConfig() { return false; } },
  };
  const bgCode = readFileSync(path.join(ROOT, 'addon', 'background.js'), 'utf8');
  const sbA = { browser: mockBrowserA, TextEncoder, TextDecoder, URL, setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout, console: { log() {}, error() {}, warn() {} } };
  vm.createContext(sbA);
  vm.runInContext(`${bgCode}\nthis.__handleRpc = handleRpc;`, sbA);

  // 1. Fresh tabs.open where initial about:blank NEVER completes -> times out without calling tabs.update!
  const openPromise = sbA.__handleRpc({ id: 1, method: 'tabs.open', params: { url: 'https://site.example/target', waitUntil: 'load' } });
  for (let tick = 0; tick < 20 && timers.size === 0; tick++) {
    await Promise.resolve();
  }
  assert.equal(timers.size, 1, 'blank tracker timeout must be armed before advancing fake clock');
  advanceMs(1600);
  const openRes = await openPromise;
  assert.equal(tabUpdateCalls, 0, 'tabs.update MUST NOT be called when initial blank completion is never observed');
  assert.equal(openRes.result?.loadStatus, 'timeout');

  // 2. When webNavigation.onCompleted is unavailable, tabs.onUpdated alone CANNOT satisfy a tracked HTTP load!
  const mockBrowserNoWn = {
    webRequest: { onBeforeRequest: makeEvent(), onBeforeSendHeaders: makeEvent(), onBeforeRedirect: makeEvent(), onHeadersReceived: makeEvent(), onCompleted: makeEvent(), onErrorOccurred: makeEvent() },
    tabs: { onRemoved: makeEvent(), onUpdated: makeEvent(), async get() { return { status: 'complete', url: 'https://site.example/x' }; } },
    webNavigation: { onCommitted: makeEvent() }, // missing onBeforeNavigate & onCompleted!
    runtime: { onMessage: makeEvent(), connectNative() { throw new Error('offline'); } },
    agentNative: { registerActors() { return new Promise(() => {}); }, async hasDirectHostConfig() { return false; } },
  };
  const sbB = { browser: mockBrowserNoWn, TextEncoder, TextDecoder, URL, setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout, console: { log() {}, error() {}, warn() {} } };
  vm.createContext(sbB);
  vm.runInContext(`${bgCode}\nthis.__createTabReadyWaiter = createTabReadyWaiter;`, sbB);

  const wUnavail = sbB.__createTabReadyWaiter(50, 'https://site.example/x', 'load', 3000);
  mockBrowserNoWn.tabs.onUpdated.emit(50, { status: 'loading' }, { url: 'https://site.example/x' });
  mockBrowserNoWn.tabs.onUpdated.emit(50, { status: 'complete' }, { url: 'https://site.example/x' });
  const rUnavail = await wUnavail.promise;
  assert.equal(rUnavail.loaded, false, 'tabs.onUpdated alone must never satisfy a tracked HTTP load without webNavigation');
  assert.equal(rUnavail.status, 'unavailable');
});

test('addon/background.js createTabReadyWaiter pre-commit abort debounce with deterministic fake timers', async () => {
  const makeEvent = () => {
    const set = new Set();
    return {
      addListener(fn) { set.add(fn); },
      removeListener(fn) { set.delete(fn); },
      emit(...args) { for (const fn of [...set]) fn(...args); },
    };
  };
  let now = 0;
  let nextTid = 1;
  const timers = new Map();
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTid++;
    timers.set(id, { fn, due: now + ms });
    return id;
  };
  const fakeClearTimeout = (id) => { timers.delete(id); };
  const advanceMs = (delta) => {
    now += delta;
    while (true) {
      const ready = [...timers.entries()].filter(([, t]) => t.due <= now).sort((a, b) => a[1].due - b[1].due);
      if (ready.length === 0) break;
      const [id, entry] = ready[0];
      timers.delete(id);
      entry.fn();
    }
  };

  const mockBrowser = {
    webRequest: { onBeforeRequest: makeEvent(), onBeforeSendHeaders: makeEvent(), onBeforeRedirect: makeEvent(), onHeadersReceived: makeEvent(), onCompleted: makeEvent(), onErrorOccurred: makeEvent() },
    tabs: { onRemoved: makeEvent(), onUpdated: makeEvent(), async get() { return { status: 'loading', url: 'about:blank' }; } },
    webNavigation: { onBeforeNavigate: makeEvent(), onCommitted: makeEvent(), onDOMContentLoaded: makeEvent(), onCompleted: makeEvent(), onErrorOccurred: makeEvent() },
    runtime: { onMessage: makeEvent(), connectNative() { throw new Error('offline'); } },
    agentNative: { registerActors() { return new Promise(() => {}); }, async hasDirectHostConfig() { return false; } },
  };
  const bgCode = readFileSync(path.join(ROOT, 'addon', 'background.js'), 'utf8');
  const sandbox = { browser: mockBrowser, TextEncoder, TextDecoder, URL, setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout, console: { log() {}, error() {}, warn() {} } };
  vm.createContext(sandbox);
  vm.runInContext(`${bgCode}\nthis.__createTabReadyWaiter = createTabReadyWaiter;`, sandbox);

  // Case A: Genuine pre-commit abort settles cleanly at 1000ms Fission grace expiry
  const wAbort = sandbox.__createTabReadyWaiter(21, 'https://site.example/a', 'load', 5000);
  let abortRes = null;
  wAbort.promise.then(r => { abortRes = r; });
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 21, frameId: 0, url: 'https://site.example/a' });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 21, frameId: 0, url: 'https://site.example/a', error: 'Error code 2152398850' });
  advanceMs(900);
  await Promise.resolve();
  assert.equal(abortRes, null, 'must still wait inside 1000ms Fission grace window');
  advanceMs(150);
  assert.equal((await wAbort.promise).status, 'aborted');

  // Case B: Commit arriving within 1000ms grace cancels abort timer and completes cleanly
  const wGraceCommit = sandbox.__createTabReadyWaiter(22, 'https://site.example/b', 'load', 5000);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 22, frameId: 0, url: 'https://site.example/b' });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 22, frameId: 0, url: 'https://site.example/b', error: 'NS_BINDING_ABORTED' });
  advanceMs(100);
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 22, frameId: 0, url: 'https://site.example/b', documentId: 'doc-b' });
  advanceMs(1200);
  mockBrowser.webNavigation.onCompleted.emit({ tabId: 22, frameId: 0, url: 'https://site.example/b', documentId: 'doc-b' });
  assert.equal((await wGraceCommit.promise).status, 'complete');

  // Case C: Fission process-swap onBeforeNavigate restart cancels original 1000ms timer even if completion arrives at +1200ms
  const wSwap = sandbox.__createTabReadyWaiter(23, 'https://site.example/c', 'load', 5000);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 23, frameId: 0, url: 'https://site.example/c' });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 23, frameId: 0, url: 'https://site.example/c', error: 'Error code 2152398850' });
  advanceMs(50);
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 23, frameId: 0, url: 'https://site.example/c' });
  advanceMs(1200);
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 23, frameId: 0, url: 'https://site.example/c', documentId: 'doc-c' });
  mockBrowser.webNavigation.onCompleted.emit({ tabId: 23, frameId: 0, url: 'https://site.example/c', documentId: 'doc-c' });
  assert.equal((await wSwap.promise).status, 'complete');
});

test('addon/experiment/api.js enforces bounded direct-host write queue backpressure and disconnects stalled hosts cleanly', async () => {
  const tmpDir = mkdtempSync(path.join(tmpdir(), 'api-backpressure-'));
  const fakeNode = path.join(tmpDir, process.platform === 'win32' ? 'node.exe' : 'node');
  const fakeCli = path.join(tmpDir, 'cli.mjs');
  writeFileSync(fakeNode, 'x');
  writeFileSync(fakeCli, 'x');

  try {
    const apiCode = readFileSync(path.join(ROOT, 'addon', 'experiment', 'api.js'), 'utf8');
    let killCount = 0;
    const spawnCalls = [];
    const procStalledWrites = [];
    const directCfgStr = JSON.stringify({ nodePath: fakeNode, cliPath: fakeCli, session: 'bp-test', allowPrivileged: false });
    const trailingSpaceRoot = '/tmp/addon-root-trailing-space ';
    const allowedDirsPrefStr = JSON.stringify([trailingSpaceRoot]);

    class MockExtensionError extends Error {}
    class MockFile {
      constructor(p) { this.path = p; }
      exists() { return existsSync(this.path); }
      isSymlink() { return false; }
      normalize() { this.path = path.resolve(this.path); }
      isFile() { return true; }
      isDirectory() { return false; }
      get leafName() { return path.basename(this.path); }
      get parent() { return { path: path.dirname(this.path) }; }
    }

    const sandbox = {
      ExtensionAPI: class {},
      ChromeUtils: {
        importESModule(uri) {
          if (uri.includes('AddonManager')) return { AddonManager: {} };
          if (uri.includes('ExtensionCommon')) {
            return {
              ExtensionCommon: {
                EventManager: class {
                  constructor(spec) { this.spec = spec; }
                  api() { return { register: this.spec.register }; }
                },
              },
            };
          }
          if (uri.includes('ExtensionUtils')) return { ExtensionError: MockExtensionError };
          if (uri.includes('FileUtils')) return { FileUtils: { File: MockFile } };
          if (uri.includes('Timer')) return { setTimeout };
          if (uri.includes('Subprocess')) {
            return {
              Subprocess: {
                async call(opts) {
                  spawnCalls.push(opts);
                  const writes = [];
                  procStalledWrites.push(writes);
                  return {
                    pid: 4240 + spawnCalls.length,
                    stdin: {
                      write() {
                        return new Promise((resolve, reject) => writes.push({ resolve, reject }));
                      },
                      close: async () => {},
                    },
                    stdout: {
                      readUint32: () => new Promise(() => {}),
                      readJSON: () => new Promise(() => {}),
                    },
                    stderr: {
                      readString: async () => '',
                    },
                    kill: async () => { killCount++; },
                  };
                },
              },
            };
          }
          throw new Error(`Unexpected module: ${uri}`);
        },
      },
      Services: {
        appinfo: { OS: process.platform === 'win32' ? 'WINNT' : 'Linux', name: 'Floorp', version: '12.21.3', platformVersion: '161.0' },
        env: { exists: () => false, get: () => '' },
        prefs: {
          PREF_STRING: 32,
          PREF_BOOL: 128,
          PREF_INT: 64,
          PREF_INVALID: 0,
          getPrefType(name) {
            if (name === 'extensions.agentNative.directHostConfig' || name === 'extensions.agentNative.allowedAddonDirs') return 32;
            return 0;
          },
          getStringPref(name) {
            if (name === 'extensions.agentNative.directHostConfig') return directCfgStr;
            if (name === 'extensions.agentNative.allowedAddonDirs') return allowedDirsPrefStr;
            return '';
          },
        },
      },
      Cc: {},
      Ci: {},
      Uint8Array,
      Uint32Array,
      TextEncoder,
      console: { log() {}, error() {} },
    };
    vm.createContext(sandbox);
    vm.runInContext(`${apiCode}\nthis.__getAllowedAddonRoots = getAllowedAddonRoots;`, sandbox);

    // 1. JSON allowedAddonDirs preserves trailing spaces verbatim (no silent .trim()!)
    assert.deepEqual([...sandbox.__getAllowedAddonRoots()], [trailingSpaceRoot]);

    const inst = new sandbox.agentNative();
    const { agentNative } = inst.getAPI({ extension: { id: 'agent-native@floorp.local', tabManager: {} } });
    await agentNative.connectDirectHost();
    assert.equal(spawnCalls[0].environment, undefined, 'initial host inherits FLOORP_AGENT_READY_FILE');

    // 2. Queue 5 x 900 KiB frames (> 4 MiB MAX_DIRECT_QUEUE_BYTES) against the stalled stdin pipe
    const bigPayload = { blob: 'A'.repeat(900 * 1024) };
    const pendingPromises = [];
    for (let i = 0; i < 4; i++) {
      pendingPromises.push(agentNative.postDirectHostMessage(bigPayload).catch(e => e));
    }
    await assert.rejects(
      agentNative.postDirectHostMessage(bigPayload),
      /write queue exceeded ceiling/i,
    );
    assert.equal(killCount, 1, 'stalled direct host must be terminated upon hitting write queue ceiling');
    const settled = await Promise.all(pendingPromises);
    assert.equal(settled.length, 4);
    for (const item of settled) {
      assert.ok(item instanceof Error, 'pending queued and in-flight writes must reject cleanly when stalled host is disconnected');
    }

    // 3. Replacement host strips FLOORP_AGENT_READY_FILE AND stale writes from old proc1 cannot corrupt proc2!
    await agentNative.connectDirectHost();
    assert.equal(spawnCalls[1].environment?.FLOORP_AGENT_READY_FILE, '', 'replacement host must strip FLOORP_AGENT_READY_FILE');
    const p2Write1 = agentNative.postDirectHostMessage({ ok: 1 });
    const p2Write2 = agentNative.postDirectHostMessage({ ok: 2 });
    // Now fire delayed completion + rejection from OLD disconnected proc1!
    for (const w of procStalledWrites[0]) w.resolve();
    await new Promise(r => setTimeout(r, 15));
    // proc2 must still have ONLY its first write (header+payload = 2 writes) in flight, NOT concurrently drained!
    assert.equal(procStalledWrites[1].length, 2, 'stale completion from old proc must NEVER trigger concurrent drain on replacement proc');
    // Resolve proc2's first write -> triggers proc2's second write cleanly!
    procStalledWrites[1][0].resolve();
    procStalledWrites[1][1].resolve();
    assert.equal((await p2Write1).queued, false);
    assert.equal(procStalledWrites[1].length, 4);
    procStalledWrites[1][2].resolve();
    procStalledWrites[1][3].resolve();
    assert.equal((await p2Write2).queued, false);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('sendIpcRequest enforces mandatory mutual HMAC-SHA256 (rejects raw-token bypass, zero raw token on wire) and terminateProcessGroupPosix preserves profile on SIGKILL survival', async () => {
  const session = `mutual-auth-${process.pid}-${Date.now()}`;
  const endpoint = defaultIpcEndpoint(session);
  const rogueReceived = [];
  const secretToken = 'MUTUAL-AUTH-SUPER-SECRET-42';

  // 1. Rogue server impersonates endpoint, replies with an invalid serverProof -> rejected with zero credential/RPC sent!
  const rogue = net.createServer((sock) => {
    sock.on('data', (chunk) => {
      rogueReceived.push(chunk.toString('utf8'));
      sock.write(`${JSON.stringify({ __ipc_handshake_reply: true, authRequired: true, serverNonce: '0123456789abcdef0123456789abcdef', serverProof: '0'.repeat(64) })}\n`);
    });
  });
  await new Promise(r => rogue.listen(endpoint, r));
  try {
    await assert.rejects(
      sendIpcRequest(endpoint, { jsonrpc: '2.0', id: 1, method: METHODS.HEALTH, params: { secretArg: 'DO_NOT_SEND' } }, { authToken: secretToken, timeoutMs: 2000 }),
      /failed mutual authentication/i,
    );
    const wire = rogueReceived.join('');
    assert.equal(wire.includes(secretToken), false, 'raw authToken must NEVER be transmitted to an unauthenticated peer');
    assert.equal(wire.includes('DO_NOT_SEND'), false, 'RPC payload must NEVER be sent before server proves possession of authToken');
    assert.equal(wire.includes('__ipc_client_proof'), false, 'client proof must NEVER be sent before server proof verifies');
  } finally {
    await new Promise(r => rogue.close(() => r()));
    if (process.platform !== 'win32') {
      try { rmSync(endpoint, { force: true }); } catch {}
    }
  }

  // 2. Real token-protected daemon MUST reject raw-token-only requests without handshake AND keep raw token off the wire!
  let dispatchCount = 0;
  const mockRuntime = {
    async handleJsonRpc(msg) {
      dispatchCount++;
      return { jsonrpc: '2.0', id: msg.id, result: { ok: true, count: dispatchCount } };
    },
  };
  const realEp = defaultIpcEndpoint(`real-hmac-${process.pid}-${Date.now()}`);
  const proxyEp = defaultIpcEndpoint(`proxy-hmac-${process.pid}-${Date.now()}`);
  const daemon = await startIpcDaemon(mockRuntime, { endpoint: realEp, authToken: secretToken });

  // Transparent wire-tap proxy recording EVERY byte exchanged between client and real daemon
  const tappedWire = [];
  const proxy = net.createServer((clientSock) => {
    const serverSock = net.createConnection(realEp);
    clientSock.on('data', (d) => { tappedWire.push(d.toString('utf8')); serverSock.write(d); });
    serverSock.on('data', (d) => { tappedWire.push(d.toString('utf8')); clientSock.write(d); });
    clientSock.once('close', () => serverSock.destroy());
    serverSock.once('close', () => clientSock.destroy());
  });
  await new Promise(r => proxy.listen(proxyEp, r));

  try {
    // 2a. Raw-token-only request without HMAC handshake MUST fail with AUTH_REQUIRED and NEVER reach dispatcher!
    const rawOnlyReply = await new Promise((resolve, reject) => {
      const s = net.createConnection(realEp);
      let buf = '';
      s.once('connect', () => {
        s.write(`${JSON.stringify({ jsonrpc: '2.0', id: 77, method: METHODS.HEALTH, params: {}, authToken: secretToken })}\n`);
      });
      s.on('data', (c) => {
        buf += c.toString('utf8');
        const nl = buf.indexOf('\n');
        if (nl >= 0) { s.destroy(); resolve(JSON.parse(buf.slice(0, nl))); }
      });
      s.once('error', reject);
    });
    assert.equal(rawOnlyReply.error?.code, ERROR_CODES.AUTH_REQUIRED, 'raw-token-only RPC without HMAC handshake must be rejected');
    assert.equal(dispatchCount, 0, 'raw-token-only RPC must NEVER reach dispatcher');

    // 2b. Legitimate mutual-HMAC sendIpcRequest (even if caller accidentally embeds authToken on request) sends ZERO raw token on the wire!
    const okReply = await sendIpcRequest(
      proxyEp,
      { jsonrpc: '2.0', id: 88, method: METHODS.HEALTH, params: {}, authToken: secretToken },
      { authToken: secretToken, timeoutMs: 3000 },
    );
    assert.equal(okReply.result?.ok, true);
    assert.equal(dispatchCount, 1);
    assert.equal(tappedWire.join('').includes(secretToken), false, 'successful authenticated exchange must transmit ZERO raw authToken bytes on the wire');

    // 2c. Unauthenticated sendIpcRequest (options.authToken omitted) MUST ALSO strip any top-level request.authToken before hitting the wire!
    tappedWire.length = 0;
    const unauthReply = await sendIpcRequest(
      proxyEp,
      { jsonrpc: '2.0', id: 89, method: METHODS.HEALTH, params: {}, authToken: 'LEAK-DIRECT-PATH-SECRET' },
      { timeoutMs: 3000 },
    );
    assert.equal(unauthReply.error?.code, ERROR_CODES.AUTH_REQUIRED);
    assert.equal(tappedWire.join('').includes('LEAK-DIRECT-PATH-SECRET'), false, 'direct unauthenticated path must strip caller-supplied top-level authToken before writing to socket');
  } finally {
    await new Promise(r => proxy.close(() => r()));
    await daemon.close();
    if (process.platform !== 'win32') {
      try { rmSync(proxyEp, { force: true }); } catch {}
    }
  }

  // 3. Deterministic POSIX teardown through cleanupLauncherResources: group surviving SIGKILL throws AND preserves profileDir!
  const preservedProfile = mkdtempSync(path.join(tmpdir(), 'posix-preserve-'));
  const cleanedProfile = mkdtempSync(path.join(tmpdir(), 'posix-clean-'));
  try {
    const signals = [];
    await assert.rejects(
      cleanupLauncherResources({
        proc: { pid: 99999, exitCode: null, kill() {} },
        procExited: false,
        exitWaitPromise: new Promise(() => {}),
        profileDir: preservedProfile,
        ephemeralProfile: true,
        keepProfile: false,
        readyDir: null,
        platform: 'linux',
        terminatePosixFn: (pgid, opts) => terminateProcessGroupPosix(pgid, {
          ...opts,
          termGraceMs: 40,
          killGraceMs: 40,
          pollIntervalMs: 10,
          killFn(pid, sig) {
            if (sig !== 0) signals.push({ pid, sig });
            return undefined; // Simulate group surviving SIGTERM and SIGKILL
          },
        }),
      }),
      /remained alive after SIGKILL.*preserving profile directory/i,
    );
    assert.deepEqual(signals, [{ pid: -99999, sig: 'SIGTERM' }, { pid: -99999, sig: 'SIGKILL' }]);
    assert.equal(existsSync(preservedProfile), true, 'cleanupLauncherResources MUST preserve profileDir when process group survives SIGKILL');

    // Whereas confirmed ESRCH termination DOES delete the ephemeral profile cleanly!
    let killed = false;
    await cleanupLauncherResources({
      proc: { pid: 77777, exitCode: 0, kill() {} },
      procExited: true,
      exitWaitPromise: Promise.resolve(),
      profileDir: cleanedProfile,
      ephemeralProfile: true,
      keepProfile: false,
      readyDir: null,
      platform: 'linux',
      terminatePosixFn: (pgid, opts) => terminateProcessGroupPosix(pgid, {
        ...opts,
        termGraceMs: 30,
        killGraceMs: 50,
        pollIntervalMs: 10,
        killFn(_pid, sig) {
          if (sig === 'SIGKILL') killed = true;
          if (sig === 0 && killed) {
            const err = new Error('No such process');
            err.code = 'ESRCH';
            throw err;
          }
        },
      }),
    });
    assert.equal(existsSync(cleanedProfile), false, 'cleanupLauncherResources must remove ephemeral profile once ESRCH confirms group exit');

    // Unexpected probe error (e.g. EIO) must surface instead of being treated as ESRCH!
    await assert.rejects(
      terminateProcessGroupPosix(88888, {
        termGraceMs: 40,
        killGraceMs: 40,
        pollIntervalMs: 10,
        killFn(_pid, sig) {
          if (sig === 0) {
            const err = new Error('I/O failure');
            err.code = 'EIO';
            throw err;
          }
        },
      }),
      /Unexpected error probing POSIX process group/i,
    );
  } finally {
    rmSync(preservedProfile, { recursive: true, force: true });
    rmSync(cleanedProfile, { recursive: true, force: true });
  }
});

test('addon/background.js page.waitFor follows cross-document navigations, handles actor destruction, real timeouts, and closed tabs with zero listener leaks', async () => {
  const makeEvent = () => {
    const set = new Set();
    return {
      addListener(fn) { set.add(fn); },
      removeListener(fn) { set.delete(fn); },
      emit(...args) { for (const fn of [...set]) fn(...args); },
      size() { return set.size; },
    };
  };

  let tabState = { id: 6, status: 'complete', url: 'https://news.ycombinator.com/' };
  let tabExists = true;
  let actorBehavior = null;

  const mockBrowser = {
    webRequest: {
      onBeforeRequest: makeEvent(),
      onBeforeSendHeaders: makeEvent(),
      onBeforeRedirect: makeEvent(),
      onHeadersReceived: makeEvent(),
      onCompleted: makeEvent(),
      onErrorOccurred: makeEvent(),
    },
    tabs: {
      onRemoved: makeEvent(),
      onUpdated: makeEvent(),
      async get(id) {
        if (!tabExists || id !== tabState.id) throw new Error(`Invalid tab ID: ${id}`);
        return { ...tabState };
      },
    },
    webNavigation: {
      onBeforeNavigate: makeEvent(),
      onCommitted: makeEvent(),
      onDOMContentLoaded: makeEvent(),
      onCompleted: makeEvent(),
      onErrorOccurred: makeEvent(),
    },
    runtime: {
      onMessage: makeEvent(),
      connectNative() { throw new Error('offline unit mock'); },
    },
    agentNative: {
      registerActors() { return new Promise(() => {}); },
      async hasDirectHostConfig() { return false; },
      async queryTabActor(tabId, messageName, payload) {
        return actorBehavior(tabId, messageName, payload);
      },
    },
  };

  const bgCode = readFileSync(path.join(ROOT, 'addon', 'background.js'), 'utf8');
  const sandbox = {
    browser: mockBrowser,
    TextEncoder,
    TextDecoder,
    URL,
    setTimeout: (fn, ms) => {
      const t = setTimeout(fn, ms);
      t.unref?.();
      return t;
    },
    clearTimeout,
    console: { log() {}, error() {}, warn() {} },
  };
  vm.createContext(sandbox);
  vm.runInContext(`${bgCode}\nthis.__handleRpc = handleRpc;`, sandbox);

  const baselineDcl = mockBrowser.webNavigation.onDOMContentLoaded.size();
  const baselineRemoved = mockBrowser.tabs.onRemoved.size();
  const baselineUpdated = mockBrowser.tabs.onUpdated.size();

  // 1. Old document fires pagehide (`navigated: true`), tab transitions to new document, waitFor matches on new doc!
  let calls = 0;
  actorBehavior = async (_tabId, _msg, payload) => {
    calls++;
    if (calls === 1) {
      tabState = { id: 6, status: 'loading', url: 'https://news.ycombinator.com/newest' };
      setTimeout(() => {
        tabState = { id: 6, status: 'complete', url: 'https://news.ycombinator.com/newest' };
        mockBrowser.webNavigation.onDOMContentLoaded.emit({ tabId: 6, frameId: 0, url: 'https://news.ycombinator.com/newest' });
      }, 25);
      return { ok: false, code: 'WAIT_TIMEOUT', navigated: true, matched: false, elapsedMs: 12, error: 'Page navigated or destroyed while waiting' };
    }
    assert.ok(payload.timeoutMs >= 50 && payload.timeoutMs <= 3000);
    return { ok: true, matched: true, elapsedMs: 5, url: 'https://news.ycombinator.com/newest' };
  };
  const r1 = await sandbox.__handleRpc({ id: 1, method: 'page.waitFor', params: { tabId: 6, urlContains: 'newest', timeoutMs: 3000 } });
  assert.equal(r1.error, undefined);
  assert.equal(r1.result.matched, true);
  assert.equal(r1.result.url, 'https://news.ycombinator.com/newest');
  assert.equal(calls, 2);
  assert.equal(mockBrowser.webNavigation.onDOMContentLoaded.size(), baselineDcl);
  assert.equal(mockBrowser.tabs.onRemoved.size(), baselineRemoved);
  assert.equal(mockBrowser.tabs.onUpdated.size(), baselineUpdated);

  // 2. Actor destroyed mid-query rejection also retries cleanly once new document loads!
  calls = 0;
  tabState = { id: 6, status: 'loading', url: 'https://news.ycombinator.com/ask' };
  actorBehavior = async () => {
    calls++;
    if (calls === 1) {
      setTimeout(() => {
        tabState = { id: 6, status: 'complete', url: 'https://news.ycombinator.com/ask' };
        mockBrowser.webNavigation.onCompleted.emit({ tabId: 6, frameId: 0, url: 'https://news.ycombinator.com/ask' });
      }, 20);
      throw new Error("Actor 'AgentNative' destroyed before query 'AgentNative:WaitFor' was resolved");
    }
    return { ok: true, matched: true, elapsedMs: 2, url: 'https://news.ycombinator.com/ask' };
  };
  const r2 = await sandbox.__handleRpc({ id: 2, method: 'page.waitFor', params: { tabId: 6, urlContains: 'ask', timeoutMs: 3000 } });
  assert.equal(r2.error, undefined);
  assert.equal(r2.result.matched, true);
  assert.equal(calls, 2);

  // 3. Genuine non-navigation timeout returns immediately without extra retries
  calls = 0;
  actorBehavior = async () => {
    calls++;
    return { ok: false, code: 'WAIT_TIMEOUT', matched: false, elapsedMs: 60, error: 'Timed out after 60ms waiting for page condition' };
  };
  const r3 = await sandbox.__handleRpc({ id: 3, method: 'page.waitFor', params: { tabId: 6, textContains: 'never-appears', timeoutMs: 60 } });
  assert.equal(r3.error.code, -32013);
  assert.equal(calls, 1);

  // 4. Tab closed while waiting for cross-document navigation aborts immediately and cleans up listeners
  calls = 0;
  tabState = { id: 6, status: 'loading', url: 'https://news.ycombinator.com/closing' };
  actorBehavior = async () => {
    calls++;
    setTimeout(() => {
      tabExists = false;
      mockBrowser.tabs.onRemoved.emit(6);
    }, 20);
    return { ok: false, code: 'WAIT_TIMEOUT', navigated: true, matched: false, elapsedMs: 5, error: 'Page navigated or destroyed while waiting' };
  };
  const r4 = await sandbox.__handleRpc({ id: 4, method: 'page.waitFor', params: { tabId: 6, urlContains: 'closing', timeoutMs: 3000 } });
  assert.equal(r4.error.code, -32013);
  assert.match(r4.error.message, /was closed while waiting/i);
  assert.equal(mockBrowser.webNavigation.onDOMContentLoaded.size(), baselineDcl);
  assert.equal(mockBrowser.tabs.onRemoved.size(), baselineRemoved);
  assert.equal(mockBrowser.tabs.onUpdated.size(), baselineUpdated);
});

test('addon/background.js page.screenshot parses PNG/JPEG dimensions, downscales adaptively under maxBytes, and supports fullPage metrics', async () => {
  const makeEvent = () => {
    const set = new Set();
    return {
      addListener(fn) { set.add(fn); },
      removeListener(fn) { set.delete(fn); },
      emit(...args) { for (const fn of [...set]) fn(...args); },
    };
  };

  // Build valid minimal PNG header claiming 640x480
  const pngBuf = Buffer.alloc(32);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(pngBuf, 0);
  pngBuf.writeUInt32BE(13, 8);
  pngBuf.write('IHDR', 12, 'ascii');
  pngBuf.writeUInt32BE(640, 16);
  pngBuf.writeUInt32BE(480, 20);
  const validPngB64 = pngBuf.toString('base64');

  // Build valid minimal JPEG with SOF0 claiming 320x200
  const jpegBuf = Buffer.from([
    0xff, 0xd8, // SOI
    0xff, 0xc0, // SOF0
    0x00, 0x0b, // length = 11
    0x08, // precision
    0x00, 0xc8, // height = 200
    0x01, 0x40, // width = 320
    0x01, 0x01, 0x11, 0x00,
    0xff, 0xd9, // EOI
  ]);
  const validJpegB64 = jpegBuf.toString('base64');

  const captureCalls = [];
  let oversizedOnFirst = false;

  const mockBrowser = {
    webRequest: {
      onBeforeRequest: makeEvent(),
      onBeforeSendHeaders: makeEvent(),
      onBeforeRedirect: makeEvent(),
      onHeadersReceived: makeEvent(),
      onCompleted: makeEvent(),
      onErrorOccurred: makeEvent(),
    },
    tabs: {
      onRemoved: makeEvent(),
      onUpdated: makeEvent(),
      async get(id) {
        if (id === 99) return { id: 99, discarded: true, url: 'https://hibernated.test/', title: 'Hibernated', cookieStoreId: 'firefox-default' };
        return { id, discarded: false, url: 'https://app.example/dash', title: 'Dash', cookieStoreId: 'firefox-container-3' };
      },
      async captureTab(tabId, opts) {
        captureCalls.push({ tabId, opts });
        if (oversizedOnFirst && captureCalls.length === 1) {
          // Oversized base64 string exceeding 16 KiB test maxBytes
          return `data:image/png;base64,${'A'.repeat(24_000)}`;
        }
        return opts.format === 'png'
          ? `data:image/png;base64,${validPngB64}`
          : `data:image/jpeg;base64,${validJpegB64}`;
      },
    },
    webNavigation: {
      onBeforeNavigate: makeEvent(),
      onCommitted: makeEvent(),
      onDOMContentLoaded: makeEvent(),
      onCompleted: makeEvent(),
      onErrorOccurred: makeEvent(),
    },
    runtime: {
      onMessage: makeEvent(),
      connectNative() { throw new Error('offline unit mock'); },
    },
    agentNative: {
      registerActors() { return new Promise(() => {}); },
      async hasDirectHostConfig() { return false; },
      async queryTabActor(_tabId, msg) {
        if (msg === 'AgentNative:ViewportMetrics') {
          return { innerWidth: 1280, innerHeight: 720, scrollWidth: 1280, scrollHeight: 2400 };
        }
        return {};
      },
    },
  };

  const bgCode = readFileSync(path.join(ROOT, 'addon', 'background.js'), 'utf8');
  const sandbox = {
    browser: mockBrowser,
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    TextEncoder,
    TextDecoder,
    URL,
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; },
    clearTimeout,
    console: { log() {}, error() {}, warn() {} },
  };
  vm.createContext(sandbox);
  vm.runInContext(`${bgCode}\nthis.__handleRpc = handleRpc;`, sandbox);

  // 1. PNG viewport capture parses exact 640x480 IHDR dimensions
  const rPng = await sandbox.__handleRpc({ id: 1, method: 'page.screenshot', params: { tabId: 4, format: 'png' } });
  assert.equal(rPng.error, undefined);
  assert.equal(rPng.result.width, 640);
  assert.equal(rPng.result.height, 480);
  assert.equal(rPng.result.cookieStoreId, 'firefox-container-3');
  assert.equal(rPng.result.downscaled, false);

  // 2. fullPage: true queries ViewportMetrics and passes bounded rect; JPEG parses 320x200 SOF0 dimensions
  captureCalls.length = 0;
  const rFull = await sandbox.__handleRpc({ id: 2, method: 'page.screenshot', params: { tabId: 4, format: 'jpeg', fullPage: true } });
  assert.equal(rFull.error, undefined);
  assert.equal(rFull.result.width, 320);
  assert.equal(rFull.result.height, 200);
  assert.equal(rFull.result.fullPage, true);
  assert.deepEqual({ ...captureCalls[0].opts.rect }, { x: 0, y: 0, width: 1280, height: 2400 });

  // 3. Oversized capture automatically steps down and flags downscaled: true
  captureCalls.length = 0;
  oversizedOnFirst = true;
  const rDown = await sandbox.__handleRpc({ id: 3, method: 'page.screenshot', params: { tabId: 4, format: 'png', maxBytes: 16384 } });
  assert.equal(rDown.error, undefined);
  assert.equal(rDown.result.downscaled, true);
  assert.equal(captureCalls.length, 2);

  // 4. Discarded tab fails clearly
  const rDiscarded = await sandbox.__handleRpc({ id: 4, method: 'page.screenshot', params: { tabId: 99 } });
  assert.ok(rDiscarded.error);
  assert.match(rDiscarded.error.message, /discarded\/hibernated/i);
});
