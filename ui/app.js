let state = null;
let currentView = 'act';
let lastDiffText = '';
const SESSION_TOKEN = document.querySelector('meta[name="agent-token"]')?.getAttribute('content') ?? '';

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') node.className = v;
    else if (k === 'textContent') node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (typeof child === 'string') node.appendChild(document.createTextNode(child));
    else if (child) node.appendChild(child);
  }
  return node;
}

async function rpc(method, params = {}) {
  const res = await fetch('/api/rpc', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Agent-Token': SESSION_TOKEN },
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
  });
  const data = await res.json().catch(() => ({ error: { message: `HTTP ${res.status}` } }));
  if (!res.ok && !data.error) return { error: { message: `HTTP ${res.status}` } };
  return data;
}

function renderTokenBars(readSavings, actSavings, diffTokens) {
  const container = document.getElementById('token-bars');
  container.replaceChildren();
  if (!readSavings && !actSavings) {
    container.appendChild(el('p', { className: 'muted', textContent: 'Live token savings metrics unavailable for current empty tab.' }));
    return;
  }
  const rawBase = Math.max(1, readSavings?.rawTokens ?? actSavings?.rawTokens ?? 1);
  const rows = [
    { label: 'Raw HTML (est)', val: rawBase, color: 'var(--bar-raw)' },
    ...(readSavings ? [{ label: 'Readability MD', val: readSavings.compactTokens, color: 'var(--bar-read)' }] : []),
    ...(actSavings ? [{ label: '@eN ARIA Tree', val: actSavings.compactTokens, color: 'var(--bar-act)' }] : []),
    ...(diffTokens !== null ? [{ label: 'Turn Diff', val: diffTokens, color: 'var(--bar-diff)' }] : []),
  ];
  for (const r of rows) {
    const pct = Math.max(2, Math.min(100, Math.round((r.val / rawBase) * 100)));
    const fill = el('div', { className: 'bar-fill' });
    fill.style.width = `${pct}%`;
    fill.style.background = r.color;
    container.appendChild(el('div', { className: 'bar-row' }, [
      el('span', { textContent: r.label }),
      el('div', { className: 'bar-track' }, [fill]),
      el('span', { className: 'bar-num', textContent: `${r.val} tok` }),
    ]));
  }
}

function renderSnapshotText() {
  if (!state) return;
  const query = document.getElementById('node-search').value.trim().toLowerCase();
  const raw = currentView === 'read'
    ? (state.readView?.markdown ?? '(No readable tab loaded)')
    : currentView === 'diff'
      ? (lastDiffText || 'Click "Turn Diff" or analyze a mutation to inspect incremental token diff.')
      : (state.actView?.text ?? '(No snapshot loaded)');
  const filtered = query
    ? raw.split('\n').filter(line => line.toLowerCase().includes(query)).join('\n') || '(No lines match filter)'
    : raw;
  document.getElementById('snapshot-output').textContent = filtered;
}

function renderInspector() {
  if (!state) return;
  const domain = document.getElementById('inspector-tab').value;
  const body = document.getElementById('inspector-body');
  body.replaceChildren();

  if (domain === 'containers') {
    body.appendChild(el('p', { className: 'muted', textContent: `${state.containers.length} Firefox/Floorp containers · ${state.cookies.length} scoped cookie(s)` }));
    for (const c of state.containers) {
      const scopedCookies = state.cookies.filter(k => (k.cookieStoreId ?? k.storeId) === c.cookieStoreId);
      body.appendChild(el('div', { className: 'item-card' }, [
        el('div', { className: 'item-head' }, [
          el('span', { textContent: c.name }),
          el('span', { className: 'pill pill-ok', textContent: c.cookieStoreId }),
        ]),
        el('div', { className: 'mono', textContent: `color=${c.color} · icon=${c.icon} · cookies=${scopedCookies.length}` }),
        ...scopedCookies.map(ck => el('div', { className: 'mono', textContent: `cookie: ${ck.name}@${ck.domain} (httpOnly=${ck.httpOnly}, secure=${ck.secure})` })),
      ]));
    }
    return;
  }

  if (domain === 'routines') {
    const routines = state.routines ?? [];
    const suggestions = state.routineSuggestions ?? [];
    const sites = state.siteMemory ?? [];
    body.appendChild(el('p', {
      className: 'muted',
      textContent: `${routines.length} compiled routine(s) · ${suggestions.length} auto-suggested pattern(s) · ${sites.length} site memory origin(s)`,
    }));
    for (const r of routines) {
      const actions = el('div', { className: 'sandbox-actions' });
      const runBtn = el('button', { type: 'button', className: 'btn btn-secondary', textContent: 'Run Zero-LLM' });
      runBtn.addEventListener('click', async () => {
        if (!state?.tabs?.length) return;
        const reply = await rpc('routines.run', { routineId: r.id, tabId: state.tabs[0].tabId, args: { status: 'failed' } });
        document.getElementById('agent-result').textContent = reply.result
          ? `Routine "${r.id}" v${reply.result.routineVersion}: ${reply.result.stepsExecuted} steps, ${reply.result.healsApplied.length} heal(s), ~${reply.result.tokensSavedEstimate} tok saved (0 LLM calls).`
          : `Routine error: ${reply.error?.message ?? 'unknown'}`;
        await loadState();
      });
      actions.appendChild(runBtn);
      if (r.revisionCount > 0) {
        const rbBtn = el('button', { type: 'button', className: 'btn btn-secondary', textContent: 'Rollback' });
        rbBtn.addEventListener('click', async () => {
          const reply = await rpc('routines.rollback', { routineId: r.id });
          document.getElementById('agent-result').textContent = reply.result
            ? `Rolled back "${r.id}" to v${reply.result.version}.`
            : `Rollback error: ${reply.error?.message ?? 'unknown'}`;
          await loadState();
        });
        actions.appendChild(rbBtn);
      }
      body.appendChild(el('div', { className: 'item-card' }, [
        el('div', { className: 'item-head' }, [
          el('span', { textContent: `${r.name} (v${r.version})` }),
          el('span', { className: 'pill pill-ok', textContent: `${r.stepCount} steps` }),
        ]),
        el('div', { className: 'mono', textContent: `id=${r.id} · runs=${r.stats.runsSucceeded}/${r.stats.runsTotal} · heals=${r.stats.healsTotal} · saved=${r.stats.tokensSavedTotal} tok` }),
        el('div', { className: 'mono', textContent: `url=${r.urlPattern || '*'} · container=${r.cookieStoreId || 'any'}` }),
        actions,
      ]));
    }
    for (const sug of suggestions) {
      const saveBtn = el('button', { type: 'button', className: 'btn btn-primary', textContent: 'Compile Suggestion' });
      saveBtn.addEventListener('click', async () => {
        const reply = await rpc('routines.save', { routine: sug.proposedRoutine });
        document.getElementById('agent-result').textContent = reply.result
          ? `Compiled suggested routine "${reply.result.id}" (${reply.result.steps.length} steps).`
          : `Compile error: ${reply.error?.message ?? 'unknown'}`;
        await loadState();
      });
      body.appendChild(el('div', { className: 'item-card' }, [
        el('div', { className: 'item-head' }, [
          el('span', { textContent: `Pattern detected (${sug.occurrences}x)` }),
          el('span', { className: 'pill pill-warn', textContent: `~${sug.estimatedTokensSavedPerRun} tok/run` }),
        ]),
        el('div', { className: 'mono', textContent: `${sug.urlPattern} · params=[${sug.parameterizedArgs.join(', ') || 'none'}]` }),
        saveBtn,
      ]));
    }
    for (const s of sites.slice(0, 4)) {
      body.appendChild(el('div', { className: 'item-card' }, [
        el('div', { className: 'item-head' }, [
          el('span', { textContent: `Site Memory: ${s.origin}` }),
          el('span', { className: 'pill pill-ok', textContent: `${s.visits} visit(s)` }),
        ]),
        el('div', { className: 'mono', textContent: `preferred=${s.preferredViewMode} · routines=${s.linkedRoutines.length} · knownGates=${s.knownGatePatterns.length}` }),
      ]));
    }
    return;
  }

  if (domain === 'har') {
    const s = state.harStats ?? { currentEntries: 0, maxEntries: 500, currentBytes: 0, maxTotalBytes: 1, evictedTotal: 0 };
    body.appendChild(el('p', {
      className: 'muted',
      textContent: `Ring ceiling: ${s.currentEntries}/${s.maxEntries} entries · ${Math.round(s.currentBytes / 1024)}/${Math.round(s.maxTotalBytes / 1024)} KiB · evicted=${s.evictedTotal}`,
    }));
    for (const entry of state.harEntries ?? []) {
      const ok = (entry.response?.status ?? 0) < 400;
      body.appendChild(el('div', { className: 'item-card' }, [
        el('div', { className: 'item-head' }, [
          el('span', { textContent: `${entry.request.method} ${entry.response.status}` }),
          el('span', { className: `pill ${ok ? 'pill-ok' : 'pill-danger'}`, textContent: `${entry.time} ms` }),
        ]),
        el('div', { className: 'mono', textContent: entry.request.url }),
        el('div', { className: 'mono', textContent: `container=${entry._cookieStoreId} · body=${entry.response.bodySize}B` }),
      ]));
    }
    return;
  }

  if (domain === 'prefs') {
    for (const p of state.prefs ?? []) {
      body.appendChild(el('div', { className: 'item-card' }, [
        el('div', { className: 'item-head' }, [
          el('span', { textContent: p.name }),
          el('span', { className: 'pill pill-ok', textContent: p.type }),
        ]),
        el('div', { className: 'mono', textContent: `value = ${JSON.stringify(p.value)} · userBranch=${Boolean(p.hasUserValue)}` }),
      ]));
    }
    return;
  }

  if (domain === 'addons') {
    for (const a of state.addons ?? []) {
      body.appendChild(el('div', { className: 'item-card' }, [
        el('div', { className: 'item-head' }, [
          el('span', { textContent: `${a.name} v${a.version}` }),
          el('span', { className: `pill ${a.enabled ? 'pill-ok' : 'pill-warn'}`, textContent: a.enabled ? 'enabled' : 'disabled' }),
        ]),
        el('div', { className: 'mono', textContent: `id=${a.id} · source=${a.sourcePath ?? 'profile'}` }),
      ]));
    }
    return;
  }

  if (domain === 'install') {
    const plan = state.installPlan;
    for (const step of plan.steps) {
      body.appendChild(el('div', { className: 'item-card' }, [el('span', { textContent: step })]));
    }
    body.appendChild(el('pre', { className: 'code-stage', textContent: plan.userJsSnippet }));
  }
}

async function loadState() {
  const res = await fetch('/api/state', { headers: { 'X-Agent-Token': SESSION_TOKEN } });
  if (!res.ok) {
    document.getElementById('agent-result').textContent = `Failed to load workbench state (HTTP ${res.status})`;
    return;
  }
  state = await res.json();

  const readSav = state.readView?.savings ?? null;
  const actSav = state.actView?.savings ?? null;
  const har = state.harStats ?? { currentEntries: 0, maxEntries: 500, currentBytes: 0, maxTotalBytes: 1, evictedTotal: 0, utilizationPercent: 0 };
  const mem = state.memory ?? { activeRefCount: 0, tabsTotal: 0, tabsDiscarded: 0 };

  document.getElementById('kpi-read-save').textContent = readSav ? `${readSav.reductionPercent}%` : 'n/a';
  document.getElementById('kpi-read-sub').textContent = readSav ? `${readSav.compactTokens} vs ${readSav.rawTokens} tok` : 'live Gecko tab';
  document.getElementById('kpi-act-save').textContent = actSav ? `${actSav.reductionPercent}%` : 'n/a';
  document.getElementById('kpi-act-sub').textContent = actSav ? `${state.actView?.nodes?.length ?? 0} refs · ${actSav.compactTokens} tok` : `${state.actView?.nodes?.length ?? 0} refs`;
  const utilPct = har.utilizationPercent ?? Number(((har.currentBytes / Math.max(1, har.maxTotalBytes)) * 100).toFixed(2));
  document.getElementById('kpi-har-mem').textContent = `${utilPct}%`;
  document.getElementById('kpi-har-sub').textContent = `${har.currentEntries}/${har.maxEntries} entries · evicted ${har.evictedTotal}`;
  document.getElementById('kpi-refs').textContent = String(mem.activeRefCount ?? state.actView?.nodes?.length ?? 0);
  document.getElementById('kpi-tabs-sub').textContent = `${mem.tabsTotal ?? state.tabs?.length ?? 0} tabs (${mem.tabsDiscarded ?? 0} discarded)`;

  renderTokenBars(readSav, actSav, null);
  renderSnapshotText();
  renderInspector();
}

document.querySelectorAll('.seg-btn').forEach((btn) => {
  btn.addEventListener('click', async () => {
    document.querySelectorAll('.seg-btn').forEach(b => {
      b.classList.remove('is-active');
      b.setAttribute('aria-selected', 'false');
    });
    btn.classList.add('is-active');
    btn.setAttribute('aria-selected', 'true');
    currentView = btn.dataset.view;
    if (currentView === 'diff' && state?.tabs?.length > 0) {
      const tabId = state.tabs[0].tabId;
      const diffRes = await rpc('page.diff', { tabId });
      lastDiffText = diffRes.result?.text ?? '';
      const diffTok = diffRes.result?.tokenSavingsVsFull?.diffTokens ?? null;
      renderTokenBars(state.readView?.savings ?? null, state.actView?.savings ?? null, diffTok);
    }
    renderSnapshotText();
  });
});

document.getElementById('node-search').addEventListener('input', renderSnapshotText);
document.getElementById('inspector-tab').addEventListener('change', renderInspector);

document.getElementById('theme-btn').addEventListener('click', (e) => {
  const root = document.documentElement;
  const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  root.setAttribute('data-theme', next);
  e.currentTarget.textContent = next === 'dark' ? 'Light theme' : 'Dark theme';
  e.currentTarget.setAttribute('aria-pressed', String(next === 'light'));
});

document.getElementById('run-agent-btn').addEventListener('click', async () => {
  if (!state?.tabs?.length) return;
  const tabId = state.tabs[0].tabId;
  const reply = await rpc('agent.run', { tabId, prompt: 'Inspect failed HAR requests and summarize tab', viewMode: currentView });
  document.getElementById('agent-result').textContent = reply.result?.summary ?? JSON.stringify(reply.error);
});

document.getElementById('heal-demo-btn').addEventListener('click', async () => {
  const res = await fetch('/api/demo/self-heal', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Agent-Token': SESSION_TOKEN },
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok || data.error) {
    document.getElementById('agent-result').textContent = `Self-heal demo failed: ${data.error ?? `HTTP ${res.status}`}`;
    return;
  }
  const heal = data.healsApplied?.[0];
  const patchText = heal?.patchedToVersion ? `auto-patched to v${heal.patchedToVersion}` : 'dry-run (disk file untouched)';
  document.getElementById('agent-result').textContent = heal
    ? `Self-healed "${heal.fromLabel}" -> "${heal.toLabel}" (Tier ${heal.tier}, confidence ${heal.confidence}, margin ${heal.margin}, ${patchText}, saved ~${data.tokensSavedEstimate} tok with 0 LLM calls).`
    : `Zero-LLM replay succeeded (${data.stepsExecuted} steps, saved ~${data.tokensSavedEstimate} tok, v${data.routineVersion}).`;
  document.getElementById('inspector-tab').value = 'routines';
  await loadState();
});

document.getElementById('handoff-btn').addEventListener('click', async () => {
  if (!state?.tabs?.length) return;
  const tabId = state.tabs[0].tabId;
  const reply = await rpc('tabs.handoffHuman', { tabId, reason: 'Human authentication / verification requested' });
  document.getElementById('agent-result').textContent = reply.result?.surfaced
    ? `Surfaced tab ${tabId} to visible window at ${reply.result.surfacedAt}`
    : JSON.stringify(reply.error);
});

document.getElementById('hibernate-btn').addEventListener('click', async () => {
  const reply = await rpc('system.hibernateIdleTabs', { idleMs: 0 });
  document.getElementById('agent-result').textContent = `Hibernated ${reply.result?.discarded?.length ?? 0} idle background tab(s).`;
  await loadState();
});

const GATE_SAMPLE = `<html><head><title>Just a moment...</title></head><body><main><h1>Verify you are human</h1><p>Complete the security captcha to continue.</p><iframe src="https://challenges.cloudflare.com/turnstile"></iframe></main></body></html>`;
const MODAL_SAMPLE = `<html><head><title>Dashboard</title><style>${'.noise{margin:0}'.repeat(30)}</style></head><body><main><h1>Billing</h1><button aria-label="Export CSV">Export CSV</button><dialog open aria-label="Cookie Preferences"><button aria-label="Accept essential">Accept essential</button></dialog></main></body></html>`;

document.getElementById('load-gate-sample').addEventListener('click', () => {
  document.getElementById('sandbox-html').value = GATE_SAMPLE;
});
document.getElementById('load-modal-sample').addEventListener('click', () => {
  document.getElementById('sandbox-html').value = MODAL_SAMPLE;
});

document.getElementById('analyze-html-btn').addEventListener('click', async () => {
  const html = document.getElementById('sandbox-html').value.trim();
  if (!html) return;
  const res = await fetch('/api/sandbox/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Agent-Token': SESSION_TOKEN },
    body: JSON.stringify({ html }),
  });
  const box = document.getElementById('sandbox-summary');
  box.replaceChildren();
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok || data.error) {
    box.appendChild(el('span', { className: 'pill pill-danger', textContent: String(data.error ?? `HTTP ${res.status}`) }));
    return;
  }
  if (data.act?.humanGate?.detected) {
    box.appendChild(el('span', { className: 'pill pill-warn', textContent: 'Human Gate Detected -> Handoff to Visible Window' }));
  }
  box.appendChild(el('div', {
    className: 'mono',
    textContent: `Readability: ${data.read.savings.compactTokens}/${data.read.savings.rawTokens} tok (${data.read.savings.reductionPercent}% saved) · @eN Act: ${data.act.savings.compactTokens} tok (${data.act.savings.reductionPercent}% saved) · Diff: ${data.diff.tokenSavingsVsFull.diffTokens} tok`,
  }));
  box.appendChild(el('pre', { className: 'code-stage', textContent: data.act.text }));
});

loadState();
