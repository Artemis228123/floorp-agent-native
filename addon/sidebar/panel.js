/* global browser */
'use strict';

const statusEl = document.getElementById('run-status');
const promptEl = document.getElementById('agent-prompt');
const modeEl = document.getElementById('view-mode');

async function refreshMetrics() {
  try {
    const resp = await browser.runtime.sendMessage({ type: 'sidebar.status' });
    const data = resp?.result;
    if (!data) return;
    document.getElementById('m-har').textContent = `${data.har.currentEntries}/${data.har.maxEntries} (${Math.round(data.har.currentBytes / 1024)} KiB)`;
    document.getElementById('m-evicted').textContent = String(data.har.evictedTotal);
    document.getElementById('m-tabs').textContent = String(data.trackedTabSnapshots);
    document.getElementById('m-inflight').textContent = String(data.inflightRequests);
  } catch (err) {
    statusEl.textContent = `Bridge unavailable: ${err?.message ?? err}`;
  }
}

document.getElementById('refresh-btn').addEventListener('click', refreshMetrics);
document.getElementById('run-btn').addEventListener('click', async () => {
  const prompt = promptEl.value.trim();
  if (!prompt) {
    statusEl.textContent = 'Enter a task prompt first.';
    return;
  }
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  const tabId = tabs[0]?.id;
  statusEl.textContent = `Dispatching agent task on tab ${tabId} (${modeEl.value} mode)...`;
  const res = await browser.runtime.sendMessage({
    type: 'sidebar.runAgent',
    params: { tabId, prompt, viewMode: modeEl.value },
  });
  statusEl.textContent = res?.queued ? `Agent task queued for tab ${tabId}.` : 'Native host not connected.';
});

refreshMetrics();
