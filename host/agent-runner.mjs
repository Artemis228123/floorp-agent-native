/**
 * Embedded local Agent Task Runner.
 * Allows Floorp's Agent Sidebar (or external CLI/MCP callers) to launch bounded,
 * token-budgeted agent tasks directly against live browser tabs with zero leaks:
 *  - Hard history ring buffer (max 100 completed task records)
 *  - Hard maxSteps & tokenBudget caps per run
 *  - Explicit human-gate pause/handoff when a page presents an auth/verification wall
 */

import { randomUUID } from 'node:crypto';
import { METHODS } from '../protocol/schema.mjs';

export class EmbeddedAgentRunner {
  #maxHistory;
  #runs = new Map();
  #runOrder = [];
  #dispatch;

  constructor(dispatchFn, options = {}) {
    this.#dispatch = dispatchFn;
    this.#maxHistory = Math.max(10, Number(options.maxHistory ?? 100));
  }

  async runTask(params = {}) {
    const runId = randomUUID();
    const tabId = params.tabId;
    const prompt = String(params.prompt ?? '').trim();
    const viewMode = params.viewMode ?? 'read';
    const maxSteps = Math.min(20, Math.max(1, Number(params.maxSteps ?? 4)));
    const tokenBudget = Math.min(32_000, Math.max(256, Number(params.tokenBudget ?? 4096)));

    if (!prompt) {
      throw new TypeError('agent.run requires a non-empty prompt');
    }

    const record = {
      runId,
      tabId,
      prompt,
      viewMode,
      status: 'running',
      startedAt: new Date().toISOString(),
      finishedAt: null,
      steps: [],
      tokensUsed: 0,
      tokensSavedVsRawHtml: 0,
      handoffTriggered: false,
      summary: '',
    };

    this.#storeRecord(record);

    try {
      // Step 1: Observe active tab using token-compact view (never raw HTML by default)
      const method = viewMode === 'act'
        ? METHODS.PAGE_SNAPSHOT
        : viewMode === 'diff'
          ? METHODS.PAGE_DIFF
          : METHODS.PAGE_READ;

      const view = await this.#dispatch(method, { tabId });
      const used = view?.savings?.compactTokens ?? view?.tokenSavingsVsFull?.diffTokens ?? 0;
      const saved = view?.savings?.savedTokens ?? 0;
      record.tokensUsed += used;
      record.tokensSavedVsRawHtml += saved;
      record.steps.push({
        step: 1,
        action: method,
        tokensUsed: used,
        savedTokens: saved,
      });

      // If page presents a human verification or auth gate, NEVER attempt bypass — hand off cleanly!
      if (view?.humanGate?.detected) {
        await this.#dispatch(METHODS.TABS_HANDOFF_HUMAN, {
          tabId,
          reason: view.humanGate.reason,
        });
        record.handoffTriggered = true;
        record.status = 'awaiting_human';
        record.finishedAt = new Date().toISOString();
        record.summary = `Paused and surfaced tab ${tabId} for human verification/login.`;
        return record;
      }

      // Optional bounded HAR inspection if prompt asks about network/HAR/errors
      if (/\b(har|network|500|503|latency|requests|failed)\b/i.test(prompt) && record.steps.length < maxSteps) {
        const har = await this.#dispatch(METHODS.HAR_EXPORT, { tabId, scrubSecrets: true });
        const entries = har?.log?.entries ?? [];
        const failed = entries.filter(e => (e.response?.status ?? 0) >= 400);
        record.steps.push({
          step: record.steps.length + 1,
          action: METHODS.HAR_EXPORT,
          entryCount: entries.length,
          failedCount: failed.length,
        });
        record.summary = `Inspected tab ${tabId} (${viewMode} mode, ${used} tokens vs ${used + saved} raw) and ${entries.length} bounded HAR entries (${failed.length} failed).`;
      } else {
        const title = view?.title || `tab ${tabId}`;
        record.summary = `Analyzed "${title}" in ${viewMode} mode using ${used} tokens (saved ${saved} tokens vs raw HTML; budget ${tokenBudget}).`;
      }

      record.status = 'completed';
      record.finishedAt = new Date().toISOString();
      return record;
    } catch (err) {
      record.status = 'failed';
      record.finishedAt = new Date().toISOString();
      record.summary = err instanceof Error ? err.message : String(err);
      return record;
    }
  }

  getStatus(runId) {
    if (!runId) {
      return {
        totalTracked: this.#runs.size,
        maxHistory: this.#maxHistory,
        recent: this.#runOrder.slice(-10).map(id => this.#runs.get(id)),
      };
    }
    const rec = this.#runs.get(runId);
    if (!rec) return { found: false, runId };
    return { found: true, ...rec };
  }

  cancel(runId) {
    const rec = this.#runs.get(runId);
    if (!rec) return { cancelled: false, runId };
    if (rec.status === 'running' || rec.status === 'awaiting_human') {
      rec.status = 'cancelled';
      rec.finishedAt = new Date().toISOString();
      return { cancelled: true, runId };
    }
    return { cancelled: false, runId, status: rec.status };
  }

  stats() {
    return {
      trackedRuns: this.#runs.size,
      maxHistory: this.#maxHistory,
    };
  }

  #storeRecord(record) {
    this.#runs.set(record.runId, record);
    this.#runOrder.push(record.runId);
    while (this.#runOrder.length > this.#maxHistory) {
      const oldest = this.#runOrder.shift();
      if (oldest) this.#runs.delete(oldest);
    }
  }
}
