import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { FloorpNativeRuntime } from '../../host/browser-simulator.mjs';
import { assertNotPrimaryProfileDir, buildXpiBuffer, discoverGeckoBinaries } from '../../host/launcher.mjs';
import { ALL_CAPABILITIES, createCapabilityPolicy } from '../../protocol/capabilities.mjs';
import { METHODS } from '../../protocol/schema.mjs';

test('buildXpiBuffer emits a valid Store-mode ZIP archive with accurate local headers, central directory, and EOCD', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'xpi-unit-'));
  try {
    writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify({ manifest_version: 2, name: 'Test' }));
    const buf = buildXpiBuffer([
      { rel: 'manifest.json', data: '{"manifest_version":2,"name":"Test"}' },
      { rel: 'sub/script.js', data: 'console.log("utf8: café 🚀");' },
    ]);
    assert.ok(Buffer.isBuffer(buf));
    // First local file header magic PK\x03\x04
    assert.equal(buf.readUInt32LE(0), 0x04034b50);
    // EOCD at the last 22 bytes PK\x05\x06 with 2 entries
    const eocdOff = buf.length - 22;
    assert.equal(buf.readUInt32LE(eocdOff), 0x06054b50);
    assert.equal(buf.readUInt16LE(eocdOff + 8), 2);
    assert.equal(buf.readUInt16LE(eocdOff + 10), 2);
    const cdOffset = buf.readUInt32LE(eocdOff + 16);
    assert.equal(buf.readUInt32LE(cdOffset), 0x02014b50);

    // Also works when given a directory path directly
    const dirZip = buildXpiBuffer(dir);
    assert.equal(dirZip.readUInt32LE(0), 0x04034b50);
    assert.equal(dirZip.readUInt16LE(dirZip.length - 22 + 10), 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('assertNotPrimaryProfileDir refuses primary Floorp/Firefox profile roots and allows isolated temp directories', () => {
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
});

test('discoverGeckoBinaries returns well-formed discovered browser entries and runtime protects extensions.agentNative.* prefs', async () => {
  const found = discoverGeckoBinaries();
  assert.ok(Array.isArray(found));
  for (const item of found) {
    assert.equal(typeof item.browser, 'string');
    assert.equal(typeof item.path, 'string');
  }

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
