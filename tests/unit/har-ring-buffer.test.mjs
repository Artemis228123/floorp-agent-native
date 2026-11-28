import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BoundedHarRingBuffer } from '../../har-buffer/ring-buffer.mjs';

test('BoundedHarRingBuffer strictly enforces entry cap, total byte cap, per-body truncation, and valid HAR 1.2 export', () => {
  const ring = new BoundedHarRingBuffer({
    maxEntries: 20,
    maxTotalBytes: 12 * 1024,
    maxBodyBytesPerEntry: 512,
  });

  for (let i = 0; i < 150; i++) {
    ring.record({
      tabId: i % 3,
      cookieStoreId: i % 2 === 0 ? 'firefox-container-1' : 'firefox-container-2',
      method: 'POST',
      url: `https://api.example.test/items/${i}`,
      status: i % 10 === 0 ? 500 : 200,
      time: 12.5,
      requestHeaders: [{ name: 'Authorization', value: `example-token-${i}` }],
      responseBody: 'X'.repeat(4096),
    });
    const st = ring.stats();
    assert.ok(st.currentEntries <= 20, `Entries exceeded cap: ${st.currentEntries}`);
    assert.ok(st.currentBytes <= 12 * 1024, `Bytes exceeded ceiling: ${st.currentBytes}`);
  }

  const stats = ring.stats();
  assert.equal(stats.recordedTotal, 150);
  assert.ok(stats.evictedTotal >= 130);

  const scrubbed = ring.exportHar({ scrubSecrets: true });
  assert.equal(scrubbed.log.version, '1.2');
  assert.ok(scrubbed.log.entries.length > 0);
  for (const entry of scrubbed.log.entries) {
    assert.ok(Buffer.byteLength(entry.response.content.text ?? '', 'utf8') <= 512);
    assert.equal(entry.response.content._truncated, true);
    const auth = entry.request.headers.find(h => h.name === 'Authorization');
    assert.match(auth.value, /^\[REDACTED:\d+B\]$/);
  }

  const tab0 = ring.exportHar({ tabId: 0 });
  assert.ok(tab0.log.entries.every(e => e._tabId === 0));

  ring.clear({ tabId: 0 });
  assert.equal(ring.exportHar({ tabId: 0 }).log.entries.length, 0);
});
