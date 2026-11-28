/**
 * Deterministic Zero-LLM Routine Replay & 3-Tier Self-Healing Runner.
 *
 * Execution tiers for each `act` step:
 *  - Tier 0 (Exact Semantic Match): 0 LLM tokens, immediate execution.
 *  - Tier 1 (Deterministic Multi-Signal Self-Healing): 0 LLM tokens, strict confidence +
 *    ambiguity-margin + destructive-action safety gates. Auto-patches routine revision on success!
 *  - Tier 2 (Optional Pluggable Single-Step LLM Healer): sends ONLY the broken step anchor +
 *    compact @eN snapshot (never restarts the full task), validates returned ref & role, executes,
 *    and auto-patches the routine revision so future runs drop back to Tier 0!
 *
 * Security & Lifecycle Invariants:
 *  - Dispatches EVERY browser operation through the caller's policy-enforcing `dispatchRpc`
 *    so container isolation, least-privilege defaults, and password redaction can NEVER be bypassed.
 *  - Pauses cleanly on human verification gates (`tabs.handoffHuman`) and stores a bounded
 *    resumable checkpoint (`resume(runId)`) so execution picks up at the exact paused step!
 *  - Enforces bounded paused-run & run-history ceilings (`maxPausedRuns = 32`, `maxHistory = 100`).
 */

import { randomUUID } from 'node:crypto';
import { clampFiniteInt, ERROR_CODES, METHODS } from '../protocol/schema.mjs';
import { createSemanticAnchor, isDestructiveLabel, resolveSemanticAnchor } from './anchor.mjs';

const ESTIMATED_TOKENS_PER_AGENT_TURN = 450;

export class RoutineRunner {
  #store;
  #dispatch;
  #healer;
  #siteMemory;
  #maxPausedRuns;
  #pausedRuns = new Map(); // runId -> { routineId, tabId, stepIndex, args, options, outputs, stepLog, createdAt }

  constructor(store, dispatchFn, options = {}) {
    this.#store = store;
    this.#dispatch = dispatchFn;
    this.#healer = typeof options.healer === 'function' ? options.healer : null;
    this.#siteMemory = options.siteMemory ?? null;
    this.#maxPausedRuns = clampFiniteInt(options.maxPausedRuns, 32, 2, 128, 'maxPausedRuns');
  }

  #storePaused(runId, state) {
    if (this.#pausedRuns.size >= this.#maxPausedRuns) {
      const oldest = this.#pausedRuns.keys().next().value;
      if (oldest) this.#pausedRuns.delete(oldest);
    }
    this.#pausedRuns.set(runId, state);
  }

  async run(params = {}) {
    const routineId = String(params.routineId ?? '');
    const routine = this.#store.get(routineId);
    if (!routine) {
      const err = new Error(`Unknown routine: ${routineId}`);
      err.rpcCode = ERROR_CODES.INVALID_PARAMS;
      throw err;
    }

    const args = params.args && typeof params.args === 'object' && !Array.isArray(params.args) ? params.args : {};
    const autoHeal = params.autoHeal !== false;
    const autoPatch = params.autoPatch !== false;
    const allowHealDestructive = Boolean(params.allowHealDestructive);
    const minConfidence = params.minConfidence;
    const ambiguityMargin = params.ambiguityMargin;
    const runId = `rrun-${randomUUID()}`;

    let tabId = params.tabId;
    if (tabId === undefined || tabId === null) {
      const firstNav = routine.steps.find(s => s.kind === 'navigate');
      const opened = await this.#dispatch(METHODS.TABS_OPEN, {
        url: firstNav?.url ?? 'about:blank',
        cookieStoreId: params.cookieStoreId ?? routine.cookieStoreId ?? undefined,
      });
      tabId = opened.tabId;
    }

    return this.#executeFromStep({
      runId,
      routine,
      tabId,
      startIndex: 0,
      args,
      options: { autoHeal, autoPatch, allowHealDestructive, minConfidence, ambiguityMargin },
      outputs: Object.create(null),
      stepLog: [],
      healsApplied: [],
      llmHealCalls: 0,
    });
  }

  async resume(params = {}) {
    const runId = String(params.runId ?? '');
    const paused = this.#pausedRuns.get(runId);
    if (!paused) {
      const err = new Error(`No paused routine run found for runId "${runId}"`);
      err.rpcCode = ERROR_CODES.INVALID_PARAMS;
      throw err;
    }
    this.#pausedRuns.delete(runId);
    const routine = this.#store.get(paused.routineId);
    if (!routine) {
      const err = new Error(`Routine "${paused.routineId}" no longer exists`);
      err.rpcCode = ERROR_CODES.INVALID_PARAMS;
      throw err;
    }
    const mergedArgs = params.args && typeof params.args === 'object'
      ? { ...paused.args, ...params.args }
      : paused.args;

    return this.#executeFromStep({
      runId,
      routine,
      tabId: paused.tabId,
      startIndex: paused.stepIndex,
      args: mergedArgs,
      options: paused.options,
      outputs: paused.outputs,
      stepLog: paused.stepLog,
      healsApplied: paused.healsApplied,
      llmHealCalls: paused.llmHealCalls,
    });
  }

  async #executeFromStep(ctx) {
    const { runId, tabId, args, options, outputs, stepLog, healsApplied } = ctx;
    let routine = ctx.routine;
    let llmHealCalls = ctx.llmHealCalls;
    let latestSnapshot = null;

    for (let i = ctx.startIndex; i < routine.steps.length; i++) {
      const step = routine.steps[i];

      if (step.kind === 'navigate') {
        const navRes = await this.#dispatch(METHODS.TABS_NAVIGATE, { tabId, url: step.url });
        latestSnapshot = null;
        stepLog.push({ step: i + 1, id: step.id, kind: 'navigate', url: navRes.url ?? step.url, tier: 0 });
        continue;
      }

      if (step.kind === 'waitFor') {
        const waitRes = await this.#dispatch(METHODS.PAGE_WAIT_FOR, {
          tabId,
          timeoutMs: step.timeoutMs,
          textContains: step.textContains,
          urlContains: step.urlContains,
          role: step.anchor?.role,
          labelContains: step.anchor?.label,
        });
        latestSnapshot = null;
        stepLog.push({ step: i + 1, id: step.id, kind: 'waitFor', matched: Boolean(waitRes.matched), elapsedMs: waitRes.elapsedMs ?? 0, tier: 0 });
        continue;
      }

      if (step.kind === 'read') {
        const readRes = await this.#dispatch(METHODS.PAGE_READ, { tabId, maxChars: step.maxChars });
        if (readRes?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, routine, i, readRes.humanGate.reason, llmHealCalls);
        }
        if (step.outputKey) outputs[step.outputKey] = readRes;
        stepLog.push({ step: i + 1, id: step.id, kind: 'read', outputKey: step.outputKey ?? null, compactTokens: readRes?.savings?.compactTokens ?? 0, tier: 0 });
        continue;
      }

      if (step.kind === 'snapshot') {
        latestSnapshot = await this.#dispatch(METHODS.PAGE_SNAPSHOT, { tabId, maxNodes: step.maxNodes });
        if (latestSnapshot?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, routine, i, latestSnapshot.humanGate.reason, llmHealCalls);
        }
        if (step.outputKey) outputs[step.outputKey] = latestSnapshot;
        stepLog.push({ step: i + 1, id: step.id, kind: 'snapshot', nodeCount: latestSnapshot.nodes?.length ?? 0, tier: 0 });
        continue;
      }

      if (step.kind === 'harExport') {
        const harRes = await this.#dispatch(METHODS.HAR_EXPORT, {
          tabId,
          scrubSecrets: step.scrubSecrets !== false,
          maxBytes: step.maxBytes,
        });
        if (step.outputKey) outputs[step.outputKey] = harRes;
        stepLog.push({ step: i + 1, id: step.id, kind: 'harExport', entries: harRes?.log?.entries?.length ?? 0, tier: 0 });
        continue;
      }

      if (step.kind === 'assert') {
        const snap = await this.#dispatch(METHODS.PAGE_SNAPSHOT, { tabId });
        latestSnapshot = snap;
        if (snap?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, routine, i, snap.humanGate.reason, llmHealCalls);
        }
        if (step.urlContains && !String(snap.url ?? '').includes(step.urlContains)) {
          return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Assert failed: URL "${snap.url}" does not contain "${step.urlContains}"`);
        }
        if (step.textContains && !String(snap.text ?? '').toLowerCase().includes(step.textContains.toLowerCase())) {
          return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Assert failed: page does not contain "${step.textContains}"`);
        }
        if (step.role || step.labelContains) {
          const ok = (snap.nodes ?? []).some(n =>
            (!step.role || n.role === step.role)
            && (!step.labelContains || String(n.label ?? '').toLowerCase().includes(step.labelContains.toLowerCase())),
          );
          if (!ok) {
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Assert failed: no node matched role="${step.role ?? '*'}" label="${step.labelContains ?? '*'}"`);
          }
        }
        stepLog.push({ step: i + 1, id: step.id, kind: 'assert', ok: true, tier: 0 });
        continue;
      }

      if (step.kind === 'act') {
        if (step.action === 'scroll') {
          const scrollRes = await this.#dispatch(METHODS.PAGE_ACT, { tabId, action: 'scroll', deltaY: step.deltaY });
          stepLog.push({ step: i + 1, id: step.id, kind: 'act', action: 'scroll', scrollY: scrollRes.scrollY, tier: 0 });
          continue;
        }

        // Always take a fresh @eN snapshot before acting so refs & actionability are current
        latestSnapshot = await this.#dispatch(METHODS.PAGE_SNAPSHOT, { tabId });
        if (latestSnapshot?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, routine, i, latestSnapshot.humanGate.reason, llmHealCalls);
        }
        this.#siteMemory?.observePage({ url: latestSnapshot.url, viewMode: 'act', humanGate: latestSnapshot.humanGate, snapshot: latestSnapshot });

        const resolution = resolveSemanticAnchor(step.anchor, latestSnapshot, {
          minConfidence: options.minConfidence,
          ambiguityMargin: options.ambiguityMargin,
          allowHealDestructive: options.allowHealDestructive,
        });

        let targetNode = null;
        let usedTier = 0;
        let healInfo = null;

        if (resolution.status === 'exact') {
          targetNode = resolution.node;
          usedTier = 0;
        } else if (resolution.status === 'healed' && options.autoHeal) {
          targetNode = resolution.node;
          usedTier = 1;
          healInfo = {
            step: i + 1,
            tier: 1,
            fromLabel: step.anchor.label,
            toLabel: targetNode.label,
            toRef: targetNode.ref,
            confidence: resolution.confidence,
            margin: resolution.margin,
            reasons: resolution.reasons,
            updatedAnchor: resolution.updatedAnchor,
          };
        } else if (resolution.status === 'destructive_blocked') {
          return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_DESTRUCTIVE_BLOCKED, resolution.reason);
        } else if (options.autoHeal && this.#healer) {
          // Tier 2: Bounded single-step pluggable LLM healer
          llmHealCalls++;
          const llmDecision = await this.#healer({
            routineId: routine.id,
            stepIndex: i,
            step,
            snapshot: latestSnapshot,
            heuristicFailure: resolution,
          });
          const pickedRef = llmDecision?.ref;
          const picked = (latestSnapshot.nodes ?? []).find(n => n.ref === pickedRef && n.actionable !== false && !n.hidden && !n.disabled && !n.obscuredBy);
          if (!picked) {
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Tier-2 healer could not resolve an actionable target for step ${i + 1} (${resolution.reason})`);
          }
          if ((step.anchor.destructive || isDestructiveLabel(picked.label)) && !options.allowHealDestructive) {
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_DESTRUCTIVE_BLOCKED, `Refusing Tier-2 heal onto destructive control "${picked.label}" without allowHealDestructive=true`);
          }
          targetNode = picked;
          usedTier = 2;
          healInfo = {
            step: i + 1,
            tier: 2,
            fromLabel: step.anchor.label,
            toLabel: picked.label,
            toRef: picked.ref,
            confidence: Number(llmDecision?.confidence ?? 0.9),
            margin: 1,
            reasons: ['tier2-llm-single-step-repair'],
            updatedAnchor: createSemanticAnchor(picked, latestSnapshot),
          };
        } else {
          const code = resolution.status === 'ambiguous'
            ? ERROR_CODES.ROUTINE_AMBIGUOUS_HEAL
            : ERROR_CODES.ROUTINE_STEP_FAILED;
          return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, code, resolution.reason, resolution.candidates);
        }

        // Resolve parameterized value (if any) without mutating stored routine
        const actParams = {
          tabId,
          ref: targetNode.ref,
          action: step.action,
          expectedVersion: latestSnapshot.snapshotVersion,
        };
        if (step.action === 'fill' || step.action === 'select') {
          if (step.valueParam) {
            const hasArg = Object.prototype.hasOwnProperty.call(args, step.valueParam);
            if (!hasArg && step.defaultValue === undefined) {
              return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.INVALID_PARAMS, `Routine "${routine.id}" requires runtime arg "${step.valueParam}" for step ${i + 1}`);
            }
            actParams.value = String(hasArg ? args[step.valueParam] : step.defaultValue);
          } else if (step.value !== undefined) {
            actParams.value = step.value;
          }
        } else if (step.action === 'pressKey') {
          actParams.key = step.key ?? 'Enter';
        }

        const actRes = await this.#dispatch(METHODS.PAGE_ACT, actParams);

        // Verify optional post-condition BEFORE committing any self-heal patch!
        if (step.postCondition) {
          const postSnap = await this.#dispatch(METHODS.PAGE_SNAPSHOT, { tabId });
          if (step.postCondition.urlContains && !String(postSnap.url ?? '').includes(step.postCondition.urlContains)) {
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Post-condition failed after step ${i + 1}: URL missing "${step.postCondition.urlContains}"`);
          }
          if (step.postCondition.textContains && !String(postSnap.text ?? '').toLowerCase().includes(step.postCondition.textContains.toLowerCase())) {
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Post-condition failed after step ${i + 1}: page missing "${step.postCondition.textContains}"`);
          }
        }

        // Verified success! Auto-patch the routine so subsequent runs hit Tier 0 immediately!
        let patchedVersion = routine.version;
        if (healInfo && options.autoPatch) {
          const patched = this.#store.patchStepAnchor(
            routine.id,
            i,
            healInfo.updatedAnchor,
            `tier-${healInfo.tier} "${healInfo.fromLabel}" -> "${healInfo.toLabel}" (score ${healInfo.confidence})`,
          );
          if (patched) {
            routine = patched;
            patchedVersion = patched.version;
          }
          const { updatedAnchor: _omit, ...publicHeal } = healInfo;
          healsApplied.push({ ...publicHeal, patchedToVersion: patchedVersion });
        } else if (healInfo) {
          const { updatedAnchor: _omit, ...publicHeal } = healInfo;
          healsApplied.push({ ...publicHeal, patchedToVersion: null });
        }

        stepLog.push({
          step: i + 1,
          id: step.id,
          kind: 'act',
          action: step.action,
          ref: targetNode.ref,
          label: targetNode.label,
          tier: usedTier,
          healed: Boolean(healInfo),
          ...(actRes?.redacted ? { redacted: true } : {}),
        });
      }
    }

    const llmTurnsAvoided = Math.max(0, routine.steps.length - llmHealCalls);
    const tokensSavedEstimate = llmTurnsAvoided * ESTIMATED_TOKENS_PER_AGENT_TURN;
    this.#store.recordRunTelemetry(routine.id, {
      succeeded: true,
      heals: healsApplied.length,
      tokensSaved: tokensSavedEstimate,
      llmTurnsAvoided,
    });

    return {
      runId,
      routineId: routine.id,
      routineVersion: routine.version,
      tabId,
      status: 'completed',
      stepsExecuted: stepLog.length,
      healsApplied,
      llmHealCalls,
      llmTurnsAvoided,
      tokensSavedEstimate,
      outputs: { ...outputs },
      stepLog,
    };
  }

  async #pauseForHumanGate(ctx, routine, stepIndex, reason, llmHealCalls) {
    await this.#dispatch(METHODS.TABS_HANDOFF_HUMAN, {
      tabId: ctx.tabId,
      reason: reason || `Routine "${routine.id}" paused at step ${stepIndex + 1} for human gate`,
    });
    this.#storePaused(ctx.runId, {
      routineId: routine.id,
      tabId: ctx.tabId,
      stepIndex,
      args: ctx.args,
      options: ctx.options,
      outputs: ctx.outputs,
      stepLog: ctx.stepLog,
      healsApplied: ctx.healsApplied,
      llmHealCalls,
      createdAt: new Date().toISOString(),
    });
    return {
      runId: ctx.runId,
      routineId: routine.id,
      routineVersion: routine.version,
      tabId: ctx.tabId,
      status: 'awaiting_human',
      pausedAtStep: stepIndex + 1,
      handoffTriggered: true,
      reason,
      healsApplied: ctx.healsApplied,
      stepLog: ctx.stepLog,
    };
  }

  #failRun(routine, runId, tabId, stepIndex, stepLog, healsApplied, llmHealCalls, code, message, candidates = null) {
    this.#store.recordRunTelemetry(routine.id, {
      succeeded: false,
      heals: healsApplied.length,
      tokensSaved: 0,
      llmTurnsAvoided: 0,
    });
    const err = new Error(message);
    err.rpcCode = code;
    err.rpcData = {
      runId,
      routineId: routine.id,
      failedStep: stepIndex + 1,
      tabId,
      healsApplied,
      llmHealCalls,
      ...(candidates ? { candidates } : {}),
    };
    throw err;
  }

  getPausedRoutineId(runId) {
    return this.#pausedRuns.get(String(runId ?? ''))?.routineId ?? null;
  }

  stats() {
    return {
      pausedRuns: this.#pausedRuns.size,
      maxPausedRuns: this.#maxPausedRuns,
    };
  }
}
