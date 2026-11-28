/**
 * Deterministic Zero-LLM Routine Replay & 3-Tier Self-Healing Runner.
 *
 * Security, Origin, & Transactional Patch Invariants:
 *  - Origin binding: validates every `act` step's live snapshot origin & URL pattern BEFORE
 *    resolving any element or supplying runtime arguments/secrets (prevents cross-origin credential leaks!).
 *  - Tier-0 & Tier-1 & Tier-2 parity: enforces role compatibility, password/non-password boundary,
 *    action control compatibility, and destructive guard (`allowHealDestructive === true` strictly!)
 *    across ALL tiers (including JS `healer` callback AND MCP/CLI `pauseForHeal` + `resume({ healRef })`!).
 *  - Immutable checkpoint pinning: `pausedRuns` (max 32, 15 min TTL) pin the exact routine version
 *    & step snapshot; `resume` fails with a conflict error if the routine definition changed while paused.
 *  - Transactional verified auto-patching: accumulates self-heal anchor updates in memory during the
 *    run and commits them atomically via `store.patchStepsBatch(id, expectedVersion, patches)` ONLY
 *    after the ENTIRE routine completes and passes all assertions/post-conditions (or skipped on `dryRunHeals: true`).
 */

import { randomUUID } from 'node:crypto';
import { clampFiniteInt, ERROR_CODES, METHODS } from '../protocol/schema.mjs';
import {
  createSemanticAnchor,
  extractOrigin,
  matchUrlPattern,
  resolveSemanticAnchor,
  validateHealedCandidate,
} from './anchor.mjs';

const ESTIMATED_TOKENS_PER_AGENT_TURN = 450;
const PAUSED_CHECKPOINT_TTL_MS = 15 * 60_000;

export class RoutineRunner {
  #store;
  #dispatch;
  #healer;
  #siteMemory;
  #maxPausedRuns;
  #pausedRuns = new Map(); // runId -> immutable pinned checkpoint

  constructor(store, dispatchFn, options = {}) {
    this.#store = store;
    this.#dispatch = dispatchFn;
    this.#healer = typeof options.healer === 'function' ? options.healer : null;
    this.#siteMemory = options.siteMemory ?? null;
    this.#maxPausedRuns = clampFiniteInt(options.maxPausedRuns, 32, 2, 128, 'maxPausedRuns');
  }

  #pruneExpiredPaused() {
    const now = Date.now();
    for (const [id, item] of this.#pausedRuns.entries()) {
      if (item.expiresAt <= now) this.#pausedRuns.delete(id);
    }
  }

  #storePaused(runId, state) {
    this.#pruneExpiredPaused();
    if (this.#pausedRuns.size >= this.#maxPausedRuns) {
      const oldest = this.#pausedRuns.keys().next().value;
      if (oldest) this.#pausedRuns.delete(oldest);
    }
    this.#pausedRuns.set(runId, { ...state, expiresAt: Date.now() + PAUSED_CHECKPOINT_TTL_MS });
  }

  getPausedInfo(runId) {
    this.#pruneExpiredPaused();
    const rec = this.#pausedRuns.get(String(runId ?? ''));
    return rec ? { routineId: rec.routineId, cookieStoreId: rec.cookieStoreId ?? rec.pinnedRoutine.cookieStoreId } : null;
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
    const autoPatch = params.autoPatch !== false && params.dryRunHeals !== true;
    const dryRunHeals = params.dryRunHeals === true;
    const pauseForHeal = params.pauseForHeal === true;
    // Strict boolean check: string "false" must NEVER enable destructive override!
    const allowHealDestructive = params.allowHealDestructive === true;
    const minConfidence = params.minConfidence;
    const ambiguityMargin = params.ambiguityMargin;
    const runId = `rrun-${randomUUID()}`;

    let tabId = params.tabId;
    let cookieStoreId = params.cookieStoreId ?? routine.cookieStoreId ?? 'firefox-default';
    if (tabId === undefined || tabId === null) {
      const firstNav = routine.steps.find(s => s.kind === 'navigate');
      const opened = await this.#dispatch(METHODS.TABS_OPEN, {
        url: firstNav?.url ?? 'about:blank',
        cookieStoreId: params.cookieStoreId ?? routine.cookieStoreId ?? undefined,
      });
      tabId = opened.tabId;
      cookieStoreId = opened.cookieStoreId ?? cookieStoreId;
    }

    return this.#executeFromStep({
      runId,
      routine,
      expectedVersion: routine.version,
      tabId,
      cookieStoreId,
      startIndex: 0,
      args,
      options: { autoHeal, autoPatch, dryRunHeals, pauseForHeal, allowHealDestructive, minConfidence, ambiguityMargin },
      outputs: Object.create(null),
      stepLog: [],
      healsApplied: [],
      pendingPatches: [],
      llmHealCalls: 0,
      suppliedHealRef: null,
    });
  }

  async resume(params = {}) {
    this.#pruneExpiredPaused();
    const runId = String(params.runId ?? '');
    const paused = this.#pausedRuns.get(runId);
    if (!paused) {
      const err = new Error(`No active paused routine run found for runId "${runId}" (may have expired after 15m TTL)`);
      err.rpcCode = ERROR_CODES.INVALID_PARAMS;
      throw err;
    }
    this.#pausedRuns.delete(runId);

    // Pin integrity check: verify the live store still matches the exact pinned version!
    const liveRoutine = this.#store.get(paused.routineId);
    if (!liveRoutine) {
      const err = new Error(`Routine "${paused.routineId}" was deleted while paused`);
      err.rpcCode = ERROR_CODES.ROUTINE_STEP_FAILED;
      throw err;
    }
    if (liveRoutine.version !== paused.expectedVersion) {
      const err = new Error(`Routine "${paused.routineId}" was modified while paused (pinned v${paused.expectedVersion}, live v${liveRoutine.version}); restart run instead of resuming stale checkpoint`);
      err.rpcCode = ERROR_CODES.ROUTINE_STEP_FAILED;
      throw err;
    }

    const mergedArgs = params.args && typeof params.args === 'object' && !Array.isArray(params.args)
      ? { ...paused.args, ...params.args }
      : paused.args;

    return this.#executeFromStep({
      runId,
      routine: paused.pinnedRoutine,
      expectedVersion: paused.expectedVersion,
      tabId: paused.tabId,
      cookieStoreId: paused.cookieStoreId ?? paused.pinnedRoutine.cookieStoreId ?? 'firefox-default',
      startIndex: paused.stepIndex,
      args: mergedArgs,
      options: paused.options,
      outputs: paused.outputs,
      stepLog: paused.stepLog,
      healsApplied: paused.healsApplied,
      pendingPatches: paused.pendingPatches,
      llmHealCalls: paused.llmHealCalls,
      suppliedHealRef: typeof params.healRef === 'string' && params.healRef.trim() ? params.healRef.trim() : null,
    });
  }

  #verifyOriginBinding(routine, step, liveUrl) {
    if (step.allowCrossOrigin === true) return { ok: true };
    const expectedPattern = step.urlPattern || routine.urlPattern;
    if (!expectedPattern) return { ok: true };
    const expectedOrigin = extractOrigin(expectedPattern);
    const liveOrigin = extractOrigin(liveUrl);
    if (expectedOrigin && liveOrigin !== expectedOrigin) {
      return {
        ok: false,
        reason: `Origin mismatch before step "${step.id}": live origin "${liveOrigin || 'unknown'}" != expected "${expectedOrigin}" (cross-origin credential/action blocked)`,
      };
    }
    if (!matchUrlPattern(expectedPattern, liveUrl)) {
      return {
        ok: false,
        reason: `URL mismatch before step "${step.id}": live URL "${liveUrl}" does not match pattern "${expectedPattern}"`,
      };
    }
    return { ok: true };
  }

  async #executeFromStep(ctx) {
    const { runId, routine, expectedVersion, tabId, args, options, outputs, stepLog, healsApplied, pendingPatches } = ctx;
    let llmHealCalls = ctx.llmHealCalls;
    let suppliedHealRef = ctx.suppliedHealRef;

    for (let i = ctx.startIndex; i < routine.steps.length; i++) {
      const step = routine.steps[i];

      if (step.kind === 'navigate') {
        const navRes = await this.#dispatch(METHODS.TABS_NAVIGATE, { tabId, url: step.url });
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
        stepLog.push({ step: i + 1, id: step.id, kind: 'waitFor', matched: Boolean(waitRes.matched), elapsedMs: waitRes.elapsedMs ?? 0, tier: 0 });
        continue;
      }

      if (step.kind === 'read') {
        const readRes = await this.#dispatch(METHODS.PAGE_READ, { tabId, maxChars: step.maxChars });
        if (readRes?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, i, readRes.humanGate.reason, llmHealCalls);
        }
        if (step.outputKey) outputs[step.outputKey] = readRes;
        stepLog.push({ step: i + 1, id: step.id, kind: 'read', outputKey: step.outputKey ?? null, compactTokens: readRes?.savings?.compactTokens ?? 0, tier: 0 });
        continue;
      }

      if (step.kind === 'snapshot') {
        const snap = await this.#dispatch(METHODS.PAGE_SNAPSHOT, { tabId, maxNodes: step.maxNodes });
        if (snap?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, i, snap.humanGate.reason, llmHealCalls);
        }
        if (step.outputKey) outputs[step.outputKey] = snap;
        stepLog.push({ step: i + 1, id: step.id, kind: 'snapshot', nodeCount: snap.nodes?.length ?? 0, tier: 0 });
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
        if (snap?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, i, snap.humanGate.reason, llmHealCalls);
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

        const latestSnapshot = await this.#dispatch(METHODS.PAGE_SNAPSHOT, { tabId });
        if (latestSnapshot?.humanGate?.detected) {
          return this.#pauseForHumanGate(ctx, i, latestSnapshot.humanGate.reason, llmHealCalls);
        }
        this.#siteMemory?.observePage({
          url: latestSnapshot.url,
          cookieStoreId: ctx.cookieStoreId,
          viewMode: 'act',
          humanGate: latestSnapshot.humanGate,
          snapshot: latestSnapshot,
        });

        // CRITICAL SECURITY: verify live page origin & URL pattern BEFORE target resolution or secret injection!
        const originCheck = this.#verifyOriginBinding(routine, step, latestSnapshot.url);
        if (!originCheck.ok) {
          return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, originCheck.reason);
        }

        let targetNode = null;
        let usedTier = 0;
        let healInfo = null;

        // If resuming with an explicit MCP/CLI Tier-2 `healRef`, validate it strictly before executing!
        if (suppliedHealRef && i === ctx.startIndex) {
          const chosenRef = suppliedHealRef;
          suppliedHealRef = null;
          llmHealCalls++;
          const picked = (latestSnapshot.nodes ?? []).find(n => n.ref === chosenRef);
          const check = validateHealedCandidate(step, picked, { allowHealDestructive: options.allowHealDestructive });
          if (!check.ok) {
            const code = check.destructiveBlocked ? ERROR_CODES.ROUTINE_DESTRUCTIVE_BLOCKED : ERROR_CODES.ROUTINE_STEP_FAILED;
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, code, `Supplied healRef "${chosenRef}" rejected: ${check.reason}`);
          }
          targetNode = picked;
          usedTier = 2;
          healInfo = {
            step: i + 1,
            stepIndex: i,
            stepId: step.id,
            tier: 2,
            fromLabel: step.anchor.label,
            toLabel: picked.label,
            toRef: picked.ref,
            confidence: 1,
            margin: 1,
            reasons: ['tier2-interactive-rpc-heal'],
            updatedAnchor: createSemanticAnchor(picked, latestSnapshot),
          };
        } else {
          const resolution = resolveSemanticAnchor(step.anchor, latestSnapshot, {
            minConfidence: options.minConfidence,
            ambiguityMargin: options.ambiguityMargin,
            allowHealDestructive: options.allowHealDestructive,
          });

          if (resolution.status === 'exact') {
            const check = validateHealedCandidate(step, resolution.node, { allowHealDestructive: options.allowHealDestructive, isHeal: false });
            if (!check.ok) {
              const code = check.destructiveBlocked ? ERROR_CODES.ROUTINE_DESTRUCTIVE_BLOCKED : ERROR_CODES.ROUTINE_STEP_FAILED;
              return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, code, check.reason);
            }
            targetNode = resolution.node;
            usedTier = 0;
          } else if (resolution.status === 'healed' && options.autoHeal) {
            const check = validateHealedCandidate(step, resolution.node, { allowHealDestructive: options.allowHealDestructive, isHeal: true });
            if (!check.ok) {
              const code = check.destructiveBlocked ? ERROR_CODES.ROUTINE_DESTRUCTIVE_BLOCKED : ERROR_CODES.ROUTINE_STEP_FAILED;
              return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, code, check.reason);
            }
            targetNode = resolution.node;
            usedTier = 1;
            healInfo = {
              step: i + 1,
              stepIndex: i,
              stepId: step.id,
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
            // Tier 2 (In-Process JS Healer Callback): validate role, password parity, control type, and destructive guard!
            llmHealCalls++;
            const llmDecision = await this.#healer({
              routineId: routine.id,
              stepIndex: i,
              step,
              snapshot: latestSnapshot,
              heuristicFailure: resolution,
            });
            const pickedRef = llmDecision?.ref;
            const picked = (latestSnapshot.nodes ?? []).find(n => n.ref === pickedRef);
            const check = validateHealedCandidate(step, picked, { allowHealDestructive: options.allowHealDestructive });
            if (!check.ok) {
              const code = check.destructiveBlocked ? ERROR_CODES.ROUTINE_DESTRUCTIVE_BLOCKED : ERROR_CODES.ROUTINE_STEP_FAILED;
              return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, code, `Tier-2 healer target rejected: ${check.reason}`);
            }
            targetNode = picked;
            usedTier = 2;
            healInfo = {
              step: i + 1,
              stepIndex: i,
              stepId: step.id,
              tier: 2,
              fromLabel: step.anchor.label,
              toLabel: picked.label,
              toRef: picked.ref,
              confidence: Number(llmDecision?.confidence ?? 0.9),
              margin: 1,
              reasons: ['tier2-llm-single-step-repair'],
              updatedAnchor: createSemanticAnchor(picked, latestSnapshot),
            };
          } else if (options.autoHeal && options.pauseForHeal) {
            // Tier 2 over MCP / CLI: return structured pause checkpoint with compact @eN snapshot!
            this.#storePaused(runId, {
              routineId: routine.id,
              expectedVersion,
              pinnedRoutine: structuredClone(routine),
              pauseReason: 'awaiting_heal',
              tabId,
              cookieStoreId: ctx.cookieStoreId,
              stepIndex: i,
              args,
              options,
              outputs,
              stepLog,
              healsApplied,
              pendingPatches,
              llmHealCalls,
              createdAt: new Date().toISOString(),
            });
            return {
              runId,
              routineId: routine.id,
              routineVersion: expectedVersion,
              tabId,
              status: 'awaiting_heal',
              pausedAtStep: i + 1,
              failedStepId: step.id,
              failedAnchor: step.anchor,
              reason: resolution.reason,
              snapshotVersion: latestSnapshot.snapshotVersion,
              compactSnapshot: latestSnapshot.text,
              candidates: resolution.candidates ?? null,
              healsApplied,
              stepLog,
            };
          } else {
            const code = resolution.status === 'ambiguous'
              ? ERROR_CODES.ROUTINE_AMBIGUOUS_HEAL
              : ERROR_CODES.ROUTINE_STEP_FAILED;
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, code, resolution.reason, resolution.candidates);
          }
        }

        // Resolve parameterized value (if any)
        const actParams = {
          tabId,
          ref: targetNode.ref,
          action: step.action,
          expectedVersion: latestSnapshot.snapshotVersion,
          ...(step.anchor.isPassword ? { _sensitiveStep: true } : {}),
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

        // Verify optional step post-condition
        if (step.postCondition) {
          const postSnap = await this.#dispatch(METHODS.PAGE_SNAPSHOT, { tabId });
          if (step.postCondition.urlContains && !String(postSnap.url ?? '').includes(step.postCondition.urlContains)) {
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Post-condition failed after step ${i + 1}: URL missing "${step.postCondition.urlContains}"`);
          }
          if (step.postCondition.textContains && !String(postSnap.text ?? '').toLowerCase().includes(step.postCondition.textContains.toLowerCase())) {
            return this.#failRun(routine, runId, tabId, i, stepLog, healsApplied, llmHealCalls, ERROR_CODES.ROUTINE_STEP_FAILED, `Post-condition failed after step ${i + 1}: page missing "${step.postCondition.textContains}"`);
          }
        }

        // Queue verified heal for transactional end-of-run commit (never poisons store on mid-run failure!)
        if (healInfo) {
          const { updatedAnchor, stepIndex, stepId, ...publicHeal } = healInfo;
          healsApplied.push({ ...publicHeal, patchedToVersion: null });
          if (options.autoPatch) {
            pendingPatches.push({
              stepIndex,
              stepId,
              updatedAnchor,
              healReason: `tier-${healInfo.tier} "${healInfo.fromLabel}" -> "${healInfo.toLabel}"`,
            });
          }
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
          ...(actRes?.redacted || step.anchor.isPassword ? { redacted: true } : {}),
        });
      }
    }

    // Transactional patch commit: ONLY commit auto-patches after full routine completion!
    let finalVersion = expectedVersion;
    if (pendingPatches.length > 0 && options.autoPatch) {
      const patched = this.#store.patchStepsBatch(routine.id, expectedVersion, pendingPatches);
      if (patched) {
        finalVersion = patched.version;
        for (const h of healsApplied) h.patchedToVersion = finalVersion;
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
      routineVersion: finalVersion,
      tabId,
      status: 'completed',
      dryRunHeals: options.dryRunHeals,
      stepsExecuted: stepLog.length,
      healsApplied,
      llmHealCalls,
      llmTurnsAvoided,
      tokensSavedEstimate,
      outputs: { ...outputs },
      stepLog,
    };
  }

  async #pauseForHumanGate(ctx, stepIndex, reason, llmHealCalls) {
    await this.#dispatch(METHODS.TABS_HANDOFF_HUMAN, {
      tabId: ctx.tabId,
      reason: reason || `Routine "${ctx.routine.id}" paused at step ${stepIndex + 1} for human gate`,
    });
    this.#storePaused(ctx.runId, {
      routineId: ctx.routine.id,
      expectedVersion: ctx.expectedVersion,
      pinnedRoutine: structuredClone(ctx.routine),
      pauseReason: 'human_gate',
      tabId: ctx.tabId,
      cookieStoreId: ctx.cookieStoreId,
      stepIndex,
      args: ctx.args,
      options: ctx.options,
      outputs: ctx.outputs,
      stepLog: ctx.stepLog,
      healsApplied: ctx.healsApplied,
      pendingPatches: ctx.pendingPatches,
      llmHealCalls,
      createdAt: new Date().toISOString(),
    });
    return {
      runId: ctx.runId,
      routineId: ctx.routine.id,
      routineVersion: ctx.expectedVersion,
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
      heals: 0,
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

  stats() {
    this.#pruneExpiredPaused();
    return {
      pausedRuns: this.#pausedRuns.size,
      maxPausedRuns: this.#maxPausedRuns,
      pausedTtlMs: PAUSED_CHECKPOINT_TTL_MS,
    };
  }
}
