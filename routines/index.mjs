/**
 * Unified Routine Engine facade combining:
 *  - BoundedRoutineStore (versioned procedural playbooks + rollback)
 *  - RoutineTraceCompiler (passive action trace ring + repeated-pattern miner + compiler)
 *  - BoundedSiteMemory (per-origin structural LRU cache)
 *  - RoutineRunner (zero-LLM replay + 3-tier self-healing + human-gate pause/resume)
 *
 * Shared by BOTH `FloorpNativeRuntime` (offline simulator) and `LiveNativeMessagingBridge`
 * (live Floorp / Firefox ESR) so recording, pattern mining, self-healing, and security checks
 * behave identically across offline tests and live browser sessions.
 */

import { ERROR_CODES, METHODS } from '../protocol/schema.mjs';
import { RoutineTraceCompiler } from './compiler.mjs';
import { RoutineRunner } from './runner.mjs';
import { BoundedSiteMemory } from './site-memory.mjs';
import { BoundedRoutineStore } from './store.mjs';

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

  #assertRoutineContainerAllowed(routine, allowedContainers) {
    if (!allowedContainers || !routine?.cookieStoreId) return;
    if (!allowedContainers.includes(routine.cookieStoreId)) {
      const err = new Error(`Routine "${routine.id}" is scoped to container "${routine.cookieStoreId}" outside session scope`);
      err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
      throw err;
    }
  }

  async invoke(method, params = {}, allowedContainers = null) {
    switch (method) {
      case METHODS.ROUTINES_RECORD_START:
        return this.#compiler.startRecording(params);

      case METHODS.ROUTINES_RECORD_STOP: {
        const res = this.#compiler.stopRecording();
        if (res.compiled && params.autoSave !== false) {
          this.#assertRoutineContainerAllowed(res.compiled, allowedContainers);
          const saved = this.#store.save(res.compiled, { reason: 'recorded' });
          if (saved.urlPattern) this.#siteMemory.linkRoutine(saved.urlPattern, saved.id);
          return { ...res, saved };
        }
        return res;
      }

      case METHODS.ROUTINES_SUGGEST:
        return this.#compiler.suggestRoutines({
          ...params,
          allowedContainerIds: allowedContainers,
        });

      case METHODS.ROUTINES_LIST: {
        const all = this.#store.list();
        if (!allowedContainers) return all;
        const allowedSet = new Set(allowedContainers);
        return all.filter(r => !r.cookieStoreId || allowedSet.has(r.cookieStoreId));
      }

      case METHODS.ROUTINES_GET: {
        const rec = this.#store.get(params.routineId ?? params.id);
        if (!rec) {
          const err = new Error(`Unknown routine: ${params.routineId ?? params.id}`);
          err.rpcCode = ERROR_CODES.INVALID_PARAMS;
          throw err;
        }
        this.#assertRoutineContainerAllowed(rec, allowedContainers);
        return rec;
      }

      case METHODS.ROUTINES_SAVE: {
        const def = params.routine ?? params;
        if (allowedContainers && def?.cookieStoreId && !allowedContainers.includes(def.cookieStoreId)) {
          const err = new Error(`Routine container "${def.cookieStoreId}" is outside session scope`);
          err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
          throw err;
        }
        const saved = this.#store.save(def, { reason: params.reason ?? 'manual-save' });
        if (saved.urlPattern) this.#siteMemory.linkRoutine(saved.urlPattern, saved.id);
        return saved;
      }

      case METHODS.ROUTINES_DELETE: {
        const id = params.routineId ?? params.id;
        const existing = this.#store.get(id);
        if (existing) this.#assertRoutineContainerAllowed(existing, allowedContainers);
        return this.#store.delete(id);
      }

      case METHODS.ROUTINES_RUN: {
        const existing = this.#store.get(params.routineId);
        if (existing) this.#assertRoutineContainerAllowed(existing, allowedContainers);
        return this.#runner.run(params);
      }

      case METHODS.ROUTINES_RESUME: {
        const pausedId = this.#runner.getPausedRoutineId(params.runId);
        if (pausedId) {
          const existing = this.#store.get(pausedId);
          if (existing) this.#assertRoutineContainerAllowed(existing, allowedContainers);
        }
        return this.#runner.resume(params);
      }

      case METHODS.ROUTINES_ROLLBACK: {
        const id = params.routineId ?? params.id;
        const existing = this.#store.get(id);
        if (existing) this.#assertRoutineContainerAllowed(existing, allowedContainers);
        return this.#store.rollback(id, params.version);
      }

      case METHODS.ROUTINES_SITE_MEMORY:
        return this.#siteMemory.query(params.origin ?? null);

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
