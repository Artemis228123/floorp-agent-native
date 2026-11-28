/* global browser */
'use strict';

const statusEl = document.getElementById('run-status');
const promptEl = document.getElementById('agent-prompt');
const modeEl = document.getElementById('view-mode');
const connDot = document.getElementById('conn-dot');

async function refreshMetrics() {
  try {
    const resp = await browser.runtime.sendMessage({ type: 'sidebar.status' });
    const connected = Boolean(resp?.health?.nativeConnected);
    connDot.style.background = connected ? 'var(--ok)' : '#f87171';
    const data = resp?.result;
    if (!data) return;
    document.getElementById('m-har').textContent = `${data.har.currentEntries}/${data.har.maxEntries} (${Math.round(data.har.currentBytes / 1024)} KiB)`;
    document.getElementById('m-evicted').textContent = String(data.har.evictedTotal);
    document.getElementById('m-tabs').textContent = String(data.cachedSnapshots ?? 0);
    document.getElementById('m-inflight').textContent = String(data.inflightRequests ?? 0);
    statusEl.textContent = connected
      ? 'Connected to Native Messaging host — zero DevTools attached.'
      : 'Native Messaging host disconnected — run `node bin/cli.mjs doctor`.';
  } catch (err) {
    connDot.style.background = '#f87171';
    statusEl.textContent = `Bridge unavailable: ${err?.message ?? err}`;
  }
}

document.getElementById('refresh-btn').addEventListener('click', refreshMetrics);
document.getElementById('run-btn').addEventListener('click', async () => {
  try {
    const prompt = promptEl.value.trim();
    if (!prompt) {
      statusEl.textContent = 'Enter a task prompt first.';
      return;
    }
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    const tabId = tabs[0]?.id;
    if (tabId === undefined) {
      statusEl.textContent = 'No active tab available in this window.';
      return;
    }
    statusEl.textContent = `Running agent task on tab ${tabId} (${modeEl.value} mode)...`;
    const res = await browser.runtime.sendMessage({
      type: 'sidebar.runAgent',
      params: { tabId, prompt, viewMode: modeEl.value },
    });
    if (res?.result?.summary) {
      statusEl.textContent = res.result.summary;
    } else if (res?.error) {
      statusEl.textContent = `Error: ${typeof res.error === 'string' ? res.error : res.error.message}`;
    } else {
      statusEl.textContent = 'Agent run finished.';
    }
  } catch (err) {
    statusEl.textContent = `Run failed: ${err?.message ?? err}`;
  }
});

refreshMetrics();
