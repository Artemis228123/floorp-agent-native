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
import { defaultIpcEndpoint, startIpcDaemon } from '../../host/ipc-server.mjs';
import {
  assertNotPrimaryProfileDir,
  buildXpiBuffer,
  crc32,
  discoverGeckoBinaries,
  launchGeckoBrowser,
} from '../../host/launcher.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy } from '../../protocol/capabilities.mjs';
import { METHODS } from '../../protocol/schema.mjs';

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

    // Reject unsafe archive entry names
    assert.throws(() => buildXpiBuffer([{ rel: '../escape.js', data: 'x' }]), /traversal/i);
    assert.throws(() => buildXpiBuffer([{ rel: '/abs/path.js', data: 'x' }]), /relative file path/i);
    assert.throws(() => buildXpiBuffer([{ rel: 'a\\b.js', data: 'x' }]), /backslashes forbidden/i);
    assert.throws(() => buildXpiBuffer([{ rel: 'dup.js', data: '1' }, { rel: 'dup.js', data: '2' }]), /Duplicate ZIP entry/i);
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

  // 1. Stale prior-doc DOMContentLoaded & NS_BINDING_ABORTED before onBeforeNavigate MUST NOT resolve new nav!
  const w1 = sandbox.__createTabReadyWaiter(7, 'https://new.example/target', 'domcontentloaded', 3000, { expectNavigation: true });
  let w1Done = false;
  w1.promise.then(() => { w1Done = true; });
  mockBrowser.webNavigation.onErrorOccurred.emit({ tabId: 7, frameId: 0, url: 'https://old.example/prev', error: 'Error code 2152398850' });
  mockBrowser.webNavigation.onDOMContentLoaded.emit({ tabId: 7, frameId: 0, url: 'https://old.example/prev' });
  await new Promise(r => setTimeout(r, 20));
  assert.equal(w1Done, false, 'stale prior-doc DOMContentLoaded & prior abort must be ignored');

  // Now the requested navigation starts, redirects, commits, and reaches DOMContentLoaded!
  mockBrowser.webNavigation.onBeforeNavigate.emit({ tabId: 7, frameId: 0, url: 'https://new.example/target' });
  mockBrowser.webNavigation.onCommitted.emit({ tabId: 7, frameId: 0, url: 'https://new.example/redirected' });
  mockBrowser.webNavigation.onDOMContentLoaded.emit({ tabId: 7, frameId: 0, url: 'https://new.example/redirected' });
  const r1 = await w1.promise;
  assert.equal(r1.loaded, true);
  assert.equal(r1.status, 'domcontentloaded');
  assert.equal(r1.url, 'https://new.example/redirected');

  // 2. Overlapping second navigation supersedes the first immediately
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
    const stalledWrites = [];
    const directCfgStr = JSON.stringify({ nodePath: fakeNode, cliPath: fakeCli, session: 'bp-test', allowPrivileged: false });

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
                async call() {
                  return {
                    pid: 4242,
                    stdin: {
                      write() {
                        // Never resolves — simulates a hung/stalled native host that stopped reading stdin!
                        return new Promise((resolve, reject) => stalledWrites.push({ resolve, reject }));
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
        appinfo: { OS: process.platform === 'win32' ? 'WINNT' : 'Linux', name: 'Floorp', version: '12.15.0', platformVersion: '152.0' },
        env: { exists: () => false, get: () => '' },
        prefs: {
          PREF_STRING: 32,
          PREF_BOOL: 128,
          PREF_INT: 64,
          PREF_INVALID: 0,
          getPrefType(name) { return name === 'extensions.agentNative.directHostConfig' ? 32 : 0; },
          getStringPref(name) { return name === 'extensions.agentNative.directHostConfig' ? directCfgStr : ''; },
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
    vm.runInContext(apiCode, sandbox);

    const inst = new sandbox.agentNative();
    const { agentNative } = inst.getAPI({ extension: { id: 'agent-native@floorp.local', tabManager: {} } });
    await agentNative.connectDirectHost();

    // Queue 5 x 900 KiB frames (> 4 MiB MAX_DIRECT_QUEUE_BYTES) against the stalled stdin pipe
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
    // ALL pending senders (including the stalled in-flight write #0!) must settle cleanly on disconnect!
    const settled = await Promise.all(pendingPromises);
    assert.equal(settled.length, 4);
    for (const item of settled) {
      assert.ok(item instanceof Error, 'pending queued and in-flight writes must reject cleanly when stalled host is disconnected');
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
