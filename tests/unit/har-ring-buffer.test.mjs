import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BoundedHarRingBuffer } from '../../har-buffer/ring-buffer.mjs';

test('BoundedHarRingBuffer enforces caps, rejects NaN configs, truncates multi-byte UTF-8 cleanly, paginates under byte budget, and filters by container', () => {
  const ring = new BoundedHarRingBuffer({
    maxEntries: 20,
    maxTotalBytes: 24 * 1024,
    maxBodyBytesPerEntry: 512,
  });

  // NaN / non-numeric ceiling configs MUST throw TypeError instead of disabling caps
  assert.throws(() => ring.configure({ maxEntries: NaN }), TypeError);
  assert.throws(() => ring.configure({ maxTotalBytes: 'unlimited' }), TypeError);
  assert.throws(() => ring.configure({ maxBodyBytesPerEntry: Infinity }), TypeError);

  // Multi-byte UTF-8 emoji/CJK body must NEVER exceed maxBodyBytesPerEntry or emit replacement chars from split codepoints
  const emojiBody = '🚀日本語テスト'.repeat(200);
  ring.record({
    tabId: 1,
    cookieStoreId: 'firefox-container-1',
    method: 'GET',
    url: 'https://api.example.test/utf8',
    status: 200,
    responseBody: emojiBody,
  });
  const utf8Export = ring.exportHar({ tabId: 1 });
  const utf8Text = utf8Export.log.entries[0].response.content.text;
  assert.ok(Buffer.byteLength(utf8Text, 'utf8') <= 512, 'UTF-8 truncated body must not exceed byte cap');
  assert.equal(utf8Text.includes('\uFFFD'), false, 'UTF-8 truncation must never split a multi-byte character');
  assert.equal(utf8Export.log.entries[0].response.content._truncated, true);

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
    assert.ok(st.currentBytes <= 24 * 1024, `Bytes exceeded ceiling: ${st.currentBytes}`);
  }

  const stats = ring.stats();
  assert.equal(stats.recordedTotal, 151);
  assert.ok(stats.evictedTotal >= 131);

  // Byte-budget pagination walks the full matched set across pages without exceeding maxBytes
  const allExported = [];
  let cursor = 0;
  let pages = 0;
  while (true) {
    const page = ring.exportHar({ scrubSecrets: true, cursor, maxBytes: 4096 });
    assert.equal(page.log.version, '1.2');
    assert.ok(page.log.entries.length > 0);
    for (const entry of page.log.entries) {
      assert.ok(Buffer.byteLength(entry.response.content.text ?? '', 'utf8') <= 512);
      const auth = entry.request.headers.find(h => h.name === 'Authorization');
      if (auth) assert.match(auth.value, /^\[REDACTED:\d+B\]$/);
      allExported.push(entry);
    }
    pages++;
    if (!page.pagination.hasMore) break;
    cursor = page.pagination.nextCursor;
  }
  assert.ok(pages >= 2, 'small maxBytes budget must paginate across multiple pages');
  assert.equal(allExported.length, ring.stats().currentEntries);

  // Container-scoped export & clear
  const onlyC1 = ring.exportHar({ allowedContainerIds: ['firefox-container-1'] });
  assert.ok(onlyC1.log.entries.length > 0);
  assert.ok(onlyC1.log.entries.every(e => e._cookieStoreId === 'firefox-container-1'));

  ring.clear({ cookieStoreId: 'firefox-container-1' });
  assert.equal(ring.exportHar({ cookieStoreId: 'firefox-container-1' }).log.entries.length, 0);
  assert.ok(ring.exportHar({ cookieStoreId: 'firefox-container-2' }).log.entries.length > 0, 'container-2 HAR must survive container-1 clear');
});
