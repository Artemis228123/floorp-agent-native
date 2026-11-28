/**
 * Unified Routine Engine facade combining:
 *  - BoundedRoutineStore (versioned procedural playbooks + rollback + exclusive atomic disk persistence)
 *  - RoutineTraceCompiler (per-tab/per-container action trace ring + repeated-pattern miner + compiler)
 *  - BoundedSiteMemory (per-origin structural LRU cache with live store-derived routine links)
 *  - RoutineRunner (zero-LLM replay + 3-tier self-healing + origin binding + interactive MCP/CLI heal pause)
 *
 * Enforces strict container authorization on BOTH existing records AND incoming payloads BEFORE
 * any upsert, overwrite, autosave, deletion, rollback, or resume!
 */

import { ERROR_CODES, METHODS } from '../protocol/schema.mjs';
import { RoutineTraceCompiler } from './compiler.mjs';
import { RoutineRunner } from './runner.mjs';
import { BoundedSiteMemory } from './site-memory.mjs';
import { BoundedRoutineStore, canonicalRoutineId } from './store.mjs';

export const ROUTINE_METHODS = new Set([
  METHODS.ROUTINES_RECORD_START,
  METHODS.ROUTINES_RECORD_STOP,
  METHODS.ROUTINES_SUGGEST,
  METHODS.ROUTINES_LIST,
  METHODS.ROUTINES_GET,
  METHODS.ROUTINES_SAVE,
  METHODS.ROUTINES_DELETE,
  METHODS.ROUTINES_RUN,
  METHODS.ROUTINES_RESUME,
  METHODS.ROUTINES_ROLLBACK,
  METHODS.ROUTINES_SITE_MEMORY,
]);

export class RoutineEngine {
  #store;
  #compiler;
  #siteMemory;
  #runner;

  constructor(dispatchFn, options = {}) {
    this.#store = new BoundedRoutineStore({
      maxRoutines: options.maxRoutines,
      maxStepsPerRoutine: options.maxStepsPerRoutine,
      maxRevisionsPerRoutine: options.maxRevisionsPerRoutine,
      filePath: options.routinesFile,
    });
    this.#compiler = new RoutineTraceCompiler({
      maxPassiveEvents: options.maxPassiveEvents,
    });
    this.#siteMemory = new BoundedSiteMemory({
      maxOrigins: options.maxOrigins,
    });
    this.#runner = new RoutineRunner(this.#store, dispatchFn, {
      healer: options.healer,
      siteMemory: this.#siteMemory,
      maxPausedRuns: options.maxPausedRuns,
    });
  }

  get store() {
    return this.#store;
  }

  get compiler() {
    return this.#compiler;
  }

  get siteMemory() {
    return this.#siteMemory;
  }

  observePage(info) {
    this.#siteMemory.observePage(info);
  }

  observeAction(event) {
    this.#compiler.observeEvent(event);
  }

  #assertContainerAllowed(cookieStoreId, allowedContainers, contextLabel) {
    if (!allowedContainers) return;
    if (!cookieStoreId || !allowedContainers.includes(cookieStoreId)) {
      const err = new Error(`${contextLabel} requires an allowed container inside session scope (got "${cookieStoreId ?? 'unscoped'}")`);
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
  }

  #assertUpsertAllowed(def, allowedContainers) {
    if (!allowedContainers) return;
    // Check incoming routine's container scope (must explicitly belong to an allowed container)
    this.#assertContainerAllowed(def?.cookieStoreId, allowedContainers, `Routine "${def?.id ?? ''}"`);
    // CRITICAL: ALSO check any EXISTING record occupying the canonical ID BEFORE overwriting or returning revisions!
    const canonId = canonicalRoutineId(def?.id);
    const existing = this.#store.get(canonId);
    if (existing) {
      this.#assertContainerAllowed(existing.cookieStoreId, allowedContainers, `Existing routine "${canonId}"`);
    }
  }

  #listScopedRoutines(allowedContainers) {
    const all = this.#store.list();
    if (!allowedContainers) return all;
    const allowedSet = new Set(allowedContainers);
    return all.filter(r => Boolean(r.cookieStoreId) && allowedSet.has(r.cookieStoreId));
  }

  async invoke(method, params = {}, allowedContainers = null) {
    switch (method) {
      case METHODS.ROUTINES_RECORD_START: {
        if (allowedContainers && params.cookieStoreId) {
          this.#assertContainerAllowed(params.cookieStoreId, allowedContainers, 'Recording session');
        }
        return this.#compiler.startRecording(params, allowedContainers);
      }

      case METHODS.ROUTINES_RECORD_STOP: {
        // Preview & authorize BEFORE removing active recording state!
        const preview = this.#compiler.previewStopRecording(params, allowedContainers);
        if (preview.compiled && params.autoSave !== false) {
          this.#assertUpsertAllowed(preview.compiled, allowedContainers);
          const saved = this.#store.save(preview.compiled, { reason: 'recorded', allowedContainers });
          this.#compiler.commitStopRecording(preview.slotKey);
          return { recording: false, compiled: preview.compiled, stepCount: preview.stepCount, saved };
        }
        this.#compiler.commitStopRecording(preview.slotKey);
        return { recording: false, compiled: preview.compiled, stepCount: preview.stepCount };
      }

      case METHODS.ROUTINES_SUGGEST:
        return this.#compiler.suggestRoutines({
          ...params,
          allowedContainerIds: allowedContainers,
        });

      case METHODS.ROUTINES_LIST:
        return this.#listScopedRoutines(allowedContainers);

      case METHODS.ROUTINES_GET: {
        const rec = this.#store.get(params.routineId ?? params.id);
        if (!rec) {
          const err = new Error(`Unknown routine: ${params.routineId ?? params.id}`);
          err.rpcCode = ERROR_CODES.INVALID_PARAMS;
          throw err;
        }
        this.#assertContainerAllowed(rec.cookieStoreId, allowedContainers, `Routine "${rec.id}"`);
        return rec;
      }

      case METHODS.ROUTINES_SAVE: {
        const def = params.routine ?? params;
        this.#assertUpsertAllowed(def, allowedContainers);
        return this.#store.save(def, { reason: params.reason ?? 'manual-save', allowedContainers });
      }

      case METHODS.ROUTINES_DELETE: {
        const id = params.routineId ?? params.id;
        const existing = this.#store.get(id);
        if (existing) this.#assertContainerAllowed(existing.cookieStoreId, allowedContainers, `Routine "${existing.id}"`);
        return this.#store.delete(id);
      }

      case METHODS.ROUTINES_RUN: {
        if (allowedContainers && params.cookieStoreId) {
          this.#assertContainerAllowed(params.cookieStoreId, allowedContainers, 'Target run container');
        }
        const existing = this.#store.get(params.routineId);
        if (existing) this.#assertContainerAllowed(existing.cookieStoreId, allowedContainers, `Routine "${existing.id}"`);
        return this.#runner.run(params);
      }

      case METHODS.ROUTINES_RESUME: {
        const pausedInfo = this.#runner.getPausedInfo(params.runId);
        if (pausedInfo) {
          this.#assertContainerAllowed(pausedInfo.cookieStoreId, allowedContainers, `Paused routine "${pausedInfo.routineId}"`);
          const liveRec = this.#store.get(pausedInfo.routineId);
          if (liveRec) {
            this.#assertContainerAllowed(liveRec.cookieStoreId, allowedContainers, `Live routine "${liveRec.id}"`);
          }
        }
        return this.#runner.resume(params);
      }

      case METHODS.ROUTINES_ROLLBACK: {
        const id = params.routineId ?? params.id;
        const existing = this.#store.get(id);
        if (existing) this.#assertContainerAllowed(existing.cookieStoreId, allowedContainers, `Routine "${existing.id}"`);
        return this.#store.rollback(id, params.version);
      }

      case METHODS.ROUTINES_SITE_MEMORY:
        return this.#siteMemory.query(params.origin ?? null, this.#listScopedRoutines(allowedContainers), allowedContainers);

      default:
        throw new Error(`Unsupported routine method: ${method}`);
    }
  }

  stats() {
    return {
      store: this.#store.stats(),
      compiler: this.#compiler.stats(),
      siteMemory: this.#siteMemory.stats(),
      runner: this.#runner.stats(),
    };
  }
}
