/**
 * Embedded local Agent Task Runner with pluggable planner support.
 * Enforces finite step/token caps, bounded history ring, cancellation checks at every step,
 * and explicit human-gate pause/handoff.
 */

import { randomUUID } from 'node:crypto';
import { clampFiniteInt, METHODS } from '../protocol/schema.mjs';

export class EmbeddedAgentRunner {
  #maxHistory;
  #runs = new Map();
  #runOrder = [];
  #dispatch;
  #planner;

  constructor(dispatchFn, options = {}) {
    this.#dispatch = dispatchFn;
    this.#maxHistory = clampFiniteInt(options.maxHistory, 100, 10, 1000, 'maxHistory');
    this.#planner = typeof options.planner === 'function' ? options.planner : null;
  }

  async runTask(params = {}) {
    const runId = randomUUID();
    const tabId = params.tabId;
    const prompt = String(params.prompt ?? '').trim();
    const viewMode = params.viewMode ?? 'read';
    const maxSteps = clampFiniteInt(params.maxSteps, 4, 1, 20, 'maxSteps');
    const tokenBudget = clampFiniteInt(params.tokenBudget, 4096, 256, 32_000, 'tokenBudget');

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
      const firstMethod = viewMode === 'act'
        ? METHODS.PAGE_SNAPSHOT
        : viewMode === 'diff'
          ? METHODS.PAGE_DIFF
          : METHODS.PAGE_READ;

      let latestView = await this.#dispatch(firstMethod, { tabId });
      if (record.status === 'cancelled') return record;

      const used = latestView?.savings?.compactTokens ?? latestView?.tokenSavingsVsFull?.diffTokens ?? 0;
      const saved = latestView?.savings?.savedTokens ?? 0;
      record.tokensUsed += used;
      record.tokensSavedVsRawHtml += saved;
      record.steps.push({ step: 1, action: firstMethod, tokensUsed: used, savedTokens: saved });

      if (latestView?.humanGate?.detected) {
        await this.#dispatch(METHODS.TABS_HANDOFF_HUMAN, { tabId, reason: latestView.humanGate.reason });
        if (record.status === 'cancelled') return record;
        record.handoffTriggered = true;
        record.status = 'awaiting_human';
        record.finishedAt = new Date().toISOString();
        record.summary = `Paused and surfaced tab ${tabId} for human verification/login.`;
        return record;
      }

      if (this.#planner) {
        while (record.steps.length < maxSteps && record.tokensUsed < tokenBudget) {
          if (record.status === 'cancelled') return record;
          const decision = await this.#planner({
            runId,
            tabId,
            prompt,
            step: record.steps.length + 1,
            remainingTokens: Math.max(0, tokenBudget - record.tokensUsed),
            latestView,
          });
          if (record.status === 'cancelled') return record;
          if (!decision || decision.done) {
            record.summary = decision?.summary || `Completed planned workflow in ${record.steps.length} step(s).`;
            record.status = 'completed';
            record.finishedAt = new Date().toISOString();
            return record;
          }
          const actionResult = await this.#dispatch(decision.method, decision.params ?? { tabId });
          if (record.status === 'cancelled') return record;
          const stepTokens = actionResult?.savings?.compactTokens ?? actionResult?.tokenSavingsVsFull?.diffTokens ?? 0;
          record.tokensUsed += stepTokens;
          record.steps.push({ step: record.steps.length + 1, action: decision.method, tokensUsed: stepTokens });
          if (actionResult?.humanGate?.detected) {
            await this.#dispatch(METHODS.TABS_HANDOFF_HUMAN, { tabId, reason: actionResult.humanGate.reason });
            if (record.status === 'cancelled') return record;
            record.handoffTriggered = true;
            record.status = 'awaiting_human';
            record.finishedAt = new Date().toISOString();
            record.summary = `Paused at step ${record.steps.length} for human verification/login.`;
            return record;
          }
          latestView = actionResult;
        }
        if (record.status === 'cancelled') return record;
        record.status = 'completed';
        record.finishedAt = new Date().toISOString();
        record.summary = `Reached step/token budget (${record.steps.length}/${maxSteps} steps, ${record.tokensUsed}/${tokenBudget} tokens).`;
        return record;
      }

      if (/\b(har|network|500|503|latency|requests|failed)\b/i.test(prompt) && record.steps.length < maxSteps) {
        const har = await this.#dispatch(METHODS.HAR_EXPORT, { tabId, scrubSecrets: true });
        if (record.status === 'cancelled') return record;
        const entries = har?.log?.entries ?? [];
        const failed = entries.filter(e => (e.response?.status ?? 0) >= 400);
        record.steps.push({ step: record.steps.length + 1, action: METHODS.HAR_EXPORT, entryCount: entries.length, failedCount: failed.length });
        record.summary = `Inspected tab ${tabId} (${viewMode} mode, ${used} tokens vs ${used + saved} raw) and ${entries.length} bounded HAR entries (${failed.length} failed).`;
      } else {
        const title = latestView?.title || `tab ${tabId}`;
        record.summary = `Analyzed "${title}" in ${viewMode} mode using ${used} tokens (saved ${saved} tokens vs raw HTML; budget ${tokenBudget}).`;
      }

      if (record.status !== 'cancelled') {
        record.status = 'completed';
        record.finishedAt = new Date().toISOString();
      }
      return record;
    } catch (err) {
      if (record.status !== 'cancelled') {
        record.status = 'failed';
        record.finishedAt = new Date().toISOString();
        record.summary = err instanceof Error ? err.message : String(err);
      }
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
    return { trackedRuns: this.#runs.size, maxHistory: this.#maxHistory };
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
