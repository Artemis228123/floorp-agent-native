import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encodeNativeMessage, NativeMessageDecoder } from '../../host/native-messaging.mjs';
import { CAPABILITIES, createCapabilityPolicy, scrubHeadersForAudit } from '../../protocol/capabilities.mjs';
import {
  createRequest,
  ERROR_CODES,
  METHODS,
  sanitizeControlChars,
  validateIncomingRequest,
} from '../../protocol/schema.mjs';

test('Native Messaging 4-byte LE framing handles split chunks, coalesced frames, and rejects oversized frames', () => {
  const m1 = createRequest(1, METHODS.HEALTH);
  const m2 = createRequest(2, METHODS.TABS_LIST);
  const combined = Buffer.concat([encodeNativeMessage(m1), encodeNativeMessage(m2)]);

  const decoder = new NativeMessageDecoder(4096);
  const decoded = [];
  // Feed 1 byte at a time to stress partial header & payload reassembly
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
});

test('JSON-RPC request validation and scoped capability policy enforce boundaries', () => {
  const ok = validateIncomingRequest(createRequest(7, METHODS.PREFS_GET, { name: 'a.b' }));
  assert.equal(ok.ok, true);
  assert.equal(validateIncomingRequest({ jsonrpc: '2.0', method: 'evil.eval' }).code, ERROR_CODES.METHOD_NOT_FOUND);
  assert.equal(validateIncomingRequest({ jsonrpc: '1.0', method: METHODS.HEALTH }).code, ERROR_CODES.INVALID_REQUEST);

  const policy = createCapabilityPolicy([CAPABILITIES.READ, CAPABILITIES.PREFS, CAPABILITIES.COOKIES], {
    readOnlyPrefs: true,
    allowedContainerIds: ['firefox-container-1'],
  });
  assert.equal(policy.canInvoke(METHODS.PAGE_READ).allowed, true);
  assert.equal(policy.canInvoke(METHODS.PREFS_GET).allowed, true);
  assert.equal(policy.canInvoke(METHODS.PREFS_SET).allowed, false);
  assert.equal(policy.canInvoke(METHODS.ADDONS_INSTALL).allowed, false);
  assert.equal(policy.canInvoke(METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-container-1' }).allowed, true);
  assert.equal(policy.canInvoke(METHODS.COOKIES_LIST, { cookieStoreId: 'firefox-container-2' }).allowed, false);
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
