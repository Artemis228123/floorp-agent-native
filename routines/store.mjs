/**
 * Bounded Procedural Routine Store with Versioned Self-Heal Revision History,
 * Optimistic Concurrency Patching, & Owner-Private Exclusive Atomic Persistence.
 *
 * Security & Memory Invariants:
 *  - Prototype-safe Map storage & canonical ID resolution (`canonicalRoutineId`)
 *  - Hard caps: maxRoutines (100), maxStepsPerRoutine (50), maxRevisionsPerRoutine (10)
 *  - Strictly rejects or scrubs literal secret values & printable keys on password steps
 *  - Zero implicit disk writes; optional explicit `filePath` uses exclusive lockfile +
 *    generation conflict check + O_CREAT|O_EXCL 0o600 temp file write + atomic rename
 *  - Restores full version, bounded revision history, and telemetry cleanly on reload
 */

import { randomBytes, randomUUID } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { clampFiniteInt, ERROR_CODES } from '../protocol/schema.mjs';
import { extractOrigin, isDestructiveLabel, sanitizeUrlForStorage, sanitizeUrlPattern } from './anchor.mjs';

export const MAX_ROUTINES = 100;
export const MAX_STEPS_PER_ROUTINE = 50;
export const MAX_REVISIONS_PER_ROUTINE = 10;

const VALID_STEP_KINDS = new Set(['navigate', 'act', 'waitFor', 'read', 'snapshot', 'harExport', 'assert']);
const VALID_ACT_TYPES = new Set(['click', 'fill', 'select', 'check', 'uncheck', 'pressKey', 'scroll']);
export const NON_TEXT_CONTROL_KEYS = new Set([
  'Enter', 'Tab', 'Escape', 'Backspace', 'Delete',
  'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
  'Home', 'End', 'PageUp', 'PageDown',
]);

const FORBIDDEN_IDENTIFIERS = new Set(['__proto__', 'constructor', 'prototype']);

export function canonicalRoutineId(rawId) {
  const clean = String(rawId ?? '').trim().replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 64);
  if (!clean || FORBIDDEN_IDENTIFIERS.has(clean)) {
    throw new TypeError(`Invalid routine id: "${String(rawId ?? '')}"`);
  }
  return clean;
}

function sanitizeIdentifier(raw, maxLen, fieldName) {
  const clean = String(raw ?? '').trim().slice(0, maxLen);
  if (!clean || FORBIDDEN_IDENTIFIERS.has(clean)) {
    throw new TypeError(`Invalid ${fieldName}: "${String(raw ?? '')}"`);
  }
  return clean;
}

function sanitizeStep(rawStep, index) {
  if (!rawStep || typeof rawStep !== 'object' || Array.isArray(rawStep)) {
    throw new TypeError(`Routine step ${index} must be an object`);
  }
  const kind = String(rawStep.kind ?? '');
  if (!VALID_STEP_KINDS.has(kind)) {
    throw new TypeError(`Unsupported routine step kind at index ${index}: "${kind}"`);
  }
  const step = {
    id: String(rawStep.id ?? `s${index + 1}`).slice(0, 32),
    kind,
  };
  if (rawStep.urlPattern) {
    const cleanPat = sanitizeUrlPattern(rawStep.urlPattern);
    if (cleanPat) step.urlPattern = cleanPat;
  }
  if (rawStep.allowCrossOrigin === true) step.allowCrossOrigin = true;

  if (kind === 'navigate') {
    step.url = sanitizeUrlForStorage(rawStep.url ?? '');
    if (!step.url) throw new TypeError(`Navigate step ${index} requires url`);
  } else if (kind === 'act') {
    const action = String(rawStep.action ?? 'click');
    if (!VALID_ACT_TYPES.has(action)) {
      throw new TypeError(`Unsupported act action "${action}" at step ${index}`);
    }
    step.action = action;
    if (action === 'scroll') {
      step.deltaY = clampFiniteInt(rawStep.deltaY, 480, -20_000, 20_000, 'deltaY');
    } else {
      if (!rawStep.anchor || typeof rawStep.anchor !== 'object') {
        throw new TypeError(`Act step ${index} (${action}) requires a semantic anchor`);
      }
      const a = rawStep.anchor;
      const isPassword = Boolean(a.isPassword || a.inputType === 'password');
      step.anchor = {
        role: String(a.role ?? '').toLowerCase().slice(0, 32),
        tag: String(a.tag ?? '').toLowerCase().slice(0, 32),
        label: String(a.label ?? '').slice(0, 120),
        labelTokens: Array.isArray(a.labelTokens) ? a.labelTokens.slice(0, 24).map(t => String(t).slice(0, 32)) : [],
        name: String(a.name ?? '').slice(0, 80),
        hrefPath: String(a.hrefPath ?? '').slice(0, 160),
        inputType: String(a.inputType ?? '').toLowerCase().slice(0, 32),
        headings: Array.isArray(a.headings) ? a.headings.slice(0, 3).map(h => String(h).slice(0, 64)) : [],
        neighbors: Array.isArray(a.neighbors) ? a.neighbors.slice(0, 4).map(n => String(n).slice(0, 48)) : [],
        destructive: Boolean(a.destructive) || isDestructiveLabel(a.label),
        isPassword,
      };
      // SECURITY: Never store literal secret values OR printable keys on password steps!
      if (action === 'fill') {
        if (isPassword) {
          step.valueParam = typeof rawStep.valueParam === 'string' && rawStep.valueParam.trim()
            ? sanitizeIdentifier(rawStep.valueParam, 48, 'valueParam')
            : 'secret';
        } else if (typeof rawStep.valueParam === 'string' && rawStep.valueParam.trim()) {
          step.valueParam = sanitizeIdentifier(rawStep.valueParam, 48, 'valueParam');
          if (rawStep.defaultValue !== undefined) step.defaultValue = String(rawStep.defaultValue).slice(0, 256);
        } else if (rawStep.value !== undefined) {
          step.value = String(rawStep.value).slice(0, 512);
        }
      } else if (action === 'select') {
        if (typeof rawStep.valueParam === 'string' && rawStep.valueParam.trim()) {
          step.valueParam = sanitizeIdentifier(rawStep.valueParam, 48, 'valueParam');
          if (rawStep.defaultValue !== undefined) step.defaultValue = String(rawStep.defaultValue).slice(0, 128);
        } else if (rawStep.value !== undefined) {
          step.value = String(rawStep.value).slice(0, 256);
        }
      } else if (action === 'pressKey') {
        const k = String(rawStep.key ?? 'Enter').slice(0, 32);
        if (isPassword && !NON_TEXT_CONTROL_KEYS.has(k)) {
          throw new TypeError(`Refusing to persist printable key on password step ${index}; use fill with valueParam instead`);
        }
        step.key = k;
      }
    }
  } else if (kind === 'waitFor') {
    step.timeoutMs = clampFiniteInt(rawStep.timeoutMs, 5000, 50, 30_000, 'timeoutMs');
    if (rawStep.textContains) step.textContains = String(rawStep.textContains).slice(0, 160);
    if (rawStep.urlContains) step.urlContains = String(rawStep.urlContains).slice(0, 200);
    if (rawStep.anchor && typeof rawStep.anchor === 'object') {
      step.anchor = {
        role: String(rawStep.anchor.role ?? '').toLowerCase().slice(0, 32),
        label: String(rawStep.anchor.label ?? '').slice(0, 120),
      };
    }
  } else if (kind === 'read') {
    step.maxChars = clampFiniteInt(rawStep.maxChars, 12_000, 128, 64_000, 'maxChars');
    if (rawStep.outputKey) step.outputKey = sanitizeIdentifier(rawStep.outputKey, 48, 'outputKey');
  } else if (kind === 'snapshot') {
    step.maxNodes = clampFiniteInt(rawStep.maxNodes, 200, 1, 500, 'maxNodes');
    if (rawStep.outputKey) step.outputKey = sanitizeIdentifier(rawStep.outputKey, 48, 'outputKey');
  } else if (kind === 'harExport') {
    step.scrubSecrets = rawStep.scrubSecrets !== false;
    step.maxBytes = clampFiniteInt(rawStep.maxBytes, 128 * 1024, 4096, 900 * 1024, 'maxBytes');
    if (rawStep.outputKey) step.outputKey = sanitizeIdentifier(rawStep.outputKey, 48, 'outputKey');
  } else if (kind === 'assert') {
    if (rawStep.urlContains) step.urlContains = String(rawStep.urlContains).slice(0, 200);
    if (rawStep.textContains) step.textContains = String(rawStep.textContains).slice(0, 160);
    if (rawStep.role) step.role = String(rawStep.role).toLowerCase().slice(0, 32);
    if (rawStep.labelContains) step.labelContains = String(rawStep.labelContains).slice(0, 120);
  }

  if (rawStep.postCondition && typeof rawStep.postCondition === 'object') {
    step.postCondition = {
      ...(rawStep.postCondition.urlContains ? { urlContains: String(rawStep.postCondition.urlContains).slice(0, 200) } : {}),
      ...(rawStep.postCondition.textContains ? { textContains: String(rawStep.postCondition.textContains).slice(0, 160) } : {}),
    };
  }
  return step;
}

export class BoundedRoutineStore {
  #maxRoutines;
  #maxSteps;
  #maxRevisions;
  #filePath;
  #diskGeneration = 0;
  #fileExpectedOnDisk = false;
  #routines = new Map(); // id -> routineRecord

  constructor(options = {}) {
    this.#maxRoutines = clampFiniteInt(options.maxRoutines, MAX_ROUTINES, 4, 500, 'maxRoutines');
    this.#maxSteps = clampFiniteInt(options.maxStepsPerRoutine, MAX_STEPS_PER_ROUTINE, 1, 200, 'maxStepsPerRoutine');
    this.#maxRevisions = clampFiniteInt(options.maxRevisionsPerRoutine, MAX_REVISIONS_PER_ROUTINE, 1, 50, 'maxRevisionsPerRoutine');
    this.#filePath = typeof options.filePath === 'string' && options.filePath.trim() ? path.resolve(options.filePath) : null;
    if (this.#filePath && existsSync(this.#filePath)) {
      this.#loadFromDisk();
      this.#fileExpectedOnDisk = true;
    }
  }

  #loadFromDisk() {
    if (lstatSync(this.#filePath).isSymbolicLink()) {
      throw new Error(`Refusing to load routines file through symbolic link: ${this.#filePath}`);
    }
    const parsed = JSON.parse(readFileSync(this.#filePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`Corrupt routines file "${this.#filePath}": root JSON value must be an object`);
    }
    if (!Number.isSafeInteger(parsed.generation) || parsed.generation < 0) {
      throw new Error(`Corrupt routines file "${this.#filePath}": missing valid non-negative integer generation counter`);
    }
    if (!Array.isArray(parsed.routines)) {
      throw new Error(`Corrupt routines file "${this.#filePath}": "routines" must be an array`);
    }
    if (parsed.routines.length > this.#maxRoutines) {
      throw new Error(`Corrupt or oversized routines file "${this.#filePath}": ${parsed.routines.length} routines exceed maxRoutines (${this.#maxRoutines})`);
    }
    this.#diskGeneration = parsed.generation;
    for (let idx = 0; idx < parsed.routines.length; idx++) {
      const item = parsed.routines[idx];
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw new Error(`Corrupt routines file "${this.#filePath}": routine at index ${idx} must be an object`);
      }
      const id = canonicalRoutineId(item.id);
      if (this.#routines.has(id)) {
        throw new Error(`Corrupt routines file "${this.#filePath}": duplicate canonical routine id "${id}" at index ${idx}`);
      }
      const rawSteps = Array.isArray(item.steps) ? item.steps : null;
      if (!rawSteps || rawSteps.length === 0 || rawSteps.length > this.#maxSteps) {
        throw new Error(`Corrupt routines file "${this.#filePath}": routine "${id}" has invalid step count`);
      }
      const steps = rawSteps.map((s, i) => sanitizeStep(s, i));
      const revisions = [];
      if (item.revisions !== undefined) {
        if (!Array.isArray(item.revisions)) {
          throw new Error(`Corrupt routines file "${this.#filePath}": routine "${id}" revisions must be an array`);
        }
        if (item.revisions.length > this.#maxRevisions) {
          throw new Error(`Corrupt or oversized routines file "${this.#filePath}": routine "${id}" has ${item.revisions.length} revisions exceeding maxRevisions (${this.#maxRevisions})`);
        }
        for (let rIdx = 0; rIdx < item.revisions.length; rIdx++) {
          const rev = item.revisions[rIdx];
          if (!rev || typeof rev !== 'object' || Array.isArray(rev) || !Array.isArray(rev.steps) || rev.steps.length === 0 || rev.steps.length > this.#maxSteps) {
            throw new Error(`Corrupt routines file "${this.#filePath}": routine "${id}" contains an invalid revision at index ${rIdx}`);
          }
          revisions.push({
            version: clampFiniteInt(rev.version, 1, 1, 1_000_000, 'rev.version'),
            savedAt: String(rev.savedAt ?? new Date().toISOString()).slice(0, 64),
            reason: String(rev.reason ?? 'restored').slice(0, 160),
            steps: rev.steps.map((s, i) => sanitizeStep(s, i)),
          });
        }
      }
      const st = item.stats ?? {};
      const record = {
        id,
        incarnationId: typeof item.incarnationId === 'string' && item.incarnationId.trim()
          ? item.incarnationId.trim().slice(0, 64)
          : randomUUID(),
        name: String(item.name ?? id).trim().slice(0, 120),
        description: String(item.description ?? '').slice(0, 280),
        urlPattern: sanitizeUrlPattern(item.urlPattern ?? ''),
        cookieStoreId: item.cookieStoreId ? String(item.cookieStoreId).slice(0, 64) : null,
        version: clampFiniteInt(item.version, 1, 1, 1_000_000, 'version'),
        createdAt: String(item.createdAt ?? new Date().toISOString()).slice(0, 64),
        updatedAt: String(item.updatedAt ?? new Date().toISOString()).slice(0, 64),
        steps,
        revisions,
        stats: {
          runsTotal: clampFiniteInt(st.runsTotal, 0, 0, 1_000_000_000, 'runsTotal'),
          runsSucceeded: clampFiniteInt(st.runsSucceeded, 0, 0, 1_000_000_000, 'runsSucceeded'),
          healsTotal: clampFiniteInt(st.healsTotal, 0, 0, 1_000_000_000, 'healsTotal'),
          tokensSavedTotal: clampFiniteInt(st.tokensSavedTotal, 0, 0, 1_000_000_000, 'tokensSavedTotal'),
          llmTurnsAvoidedTotal: clampFiniteInt(st.llmTurnsAvoidedTotal, 0, 0, 1_000_000_000, 'llmTurnsAvoidedTotal'),
          lastRunAt: st.lastRunAt ? String(st.lastRunAt).slice(0, 64) : null,
        },
      };
      this.#routines.set(id, record);
    }
  }

  #persistToDisk() {
    if (!this.#filePath) return;
    const dir = path.dirname(this.#filePath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });

    // Exclusive lockfile + strict generation & integrity verification prevents silent lost updates
    const lockPath = `${this.#filePath}.lock`;
    let lockFd = null;
    try {
      lockFd = openSync(lockPath, 'wx', 0o600);
    } catch (lockErr) {
      throw new Error(`Routines file is locked by another writer (${lockPath}): ${lockErr.message}`);
    }

    const tmpPath = `${this.#filePath}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
    let tmpFd = null;
    try {
      if (existsSync(this.#filePath)) {
        if (lstatSync(this.#filePath).isSymbolicLink()) {
          throw new Error(`Refusing to overwrite symbolic link routines file: ${this.#filePath}`);
        }
        let onDisk;
        try {
          onDisk = JSON.parse(readFileSync(this.#filePath, 'utf8'));
        } catch (readErr) {
          throw new Error(`Cannot verify routines file generation; disk state is unreadable or corrupt: ${readErr instanceof Error ? readErr.message : String(readErr)}`);
        }
        if (!Number.isSafeInteger(onDisk?.generation) || onDisk.generation < 0) {
          throw new Error('Cannot verify routines file generation; disk file is missing a valid integer generation counter');
        }
        if (onDisk.generation !== this.#diskGeneration) {
          throw new Error(`Routines file generation conflict (expected ${this.#diskGeneration}, on disk ${onDisk.generation}); reload before writing`);
        }
      } else if (this.#fileExpectedOnDisk || this.#diskGeneration > 0) {
        throw new Error(`Routines file disappeared unexpectedly on disk (expected generation ${this.#diskGeneration}); refusing to overwrite`);
      }

      const nextGen = this.#diskGeneration + 1;
      const payload = JSON.stringify({
        version: '1.3.0',
        generation: nextGen,
        updatedAt: new Date().toISOString(),
        routines: [...this.#routines.values()],
      }, null, 2);

      // O_CREAT | O_EXCL with 0o600 ensures temp file cannot follow an attacker symlink or leak via 022 umask!
      tmpFd = openSync(tmpPath, 'wx', 0o600);
      writeFileSync(tmpFd, payload, 'utf8');
      closeSync(tmpFd);
      tmpFd = null;
      if (process.platform !== 'win32') {
        chmodSync(tmpPath, 0o600);
      }
      renameSync(tmpPath, this.#filePath);
      this.#diskGeneration = nextGen;
      this.#fileExpectedOnDisk = true;
    } catch (err) {
      if (tmpFd !== null) {
        try { closeSync(tmpFd); } catch {}
      }
      try { rmSync(tmpPath, { force: true }); } catch {}
      throw err;
    } finally {
      if (lockFd !== null) {
        try { closeSync(lockFd); } catch {}
      }
      try { rmSync(lockPath, { force: true }); } catch {}
    }
  }

  save(rawRoutine, options = {}) {
    if (!rawRoutine || typeof rawRoutine !== 'object' || Array.isArray(rawRoutine)) {
      throw new TypeError('Routine definition must be an object');
    }
    const id = canonicalRoutineId(rawRoutine.id);
    const name = String(rawRoutine.name ?? id).trim().slice(0, 120);
    const rawSteps = Array.isArray(rawRoutine.steps) ? rawRoutine.steps : [];
    if (rawSteps.length === 0) {
      throw new TypeError('Routine must contain at least 1 step');
    }
    if (rawSteps.length > this.#maxSteps) {
      throw new RangeError(`Routine step count (${rawSteps.length}) exceeds cap (${this.#maxSteps})`);
    }
    const urlPattern = sanitizeUrlPattern(rawRoutine.urlPattern ?? '');
    const steps = rawSteps.map((s, i) => sanitizeStep(s, i));
    // Enforce concrete origin binding at save time for password-bearing steps unless allowCrossOrigin === true
    for (const s of steps) {
      if (s.kind === 'act' && s.anchor?.isPassword && s.allowCrossOrigin !== true) {
        const effPat = s.urlPattern || urlPattern;
        if (!extractOrigin(effPat)) {
          throw new TypeError(`Password step "${s.id}" requires a concrete origin urlPattern unless allowCrossOrigin: true`);
        }
      }
    }

    const existing = this.#routines.get(id);
    const snapshotBefore = this.#filePath && !options.skipPersist ? [...this.#routines.entries()] : null;

    if (!existing && this.#routines.size >= this.#maxRoutines) {
      const allowedSet = Array.isArray(options.allowedContainers) ? new Set(options.allowedContainers) : null;
      let victimKey = null;
      for (const [k, rec] of this.#routines.entries()) {
        if (!allowedSet || (rec.cookieStoreId && allowedSet.has(rec.cookieStoreId))) {
          victimKey = k;
          break;
        }
      }
      if (!victimKey) {
        const err = new Error(`Routine store capacity (${this.#maxRoutines}) reached; refusing to evict routines owned by another container`);
        err.rpcCode = ERROR_CODES.MEMORY_LIMIT_EXCEEDED;
        throw err;
      }
      this.#routines.delete(victimKey);
    }

    const now = new Date().toISOString();
    const version = existing ? existing.version + 1 : 1;
    const incarnationId = existing?.incarnationId ?? randomUUID();
    const revisions = existing ? [...existing.revisions] : [];
    if (existing) {
      revisions.push({
        version: existing.version,
        savedAt: existing.updatedAt,
        reason: options.reason ?? 'update',
        steps: structuredClone(existing.steps),
      });
      while (revisions.length > this.#maxRevisions) {
        revisions.shift();
      }
    }

    const record = {
      id,
      incarnationId,
      name,
      description: String(rawRoutine.description ?? '').slice(0, 280),
      urlPattern,
      cookieStoreId: rawRoutine.cookieStoreId ? String(rawRoutine.cookieStoreId).slice(0, 64) : null,
      version,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      steps,
      revisions,
      stats: existing?.stats ? { ...existing.stats } : {
        runsTotal: 0,
        runsSucceeded: 0,
        healsTotal: 0,
        tokensSavedTotal: 0,
        llmTurnsAvoidedTotal: 0,
        lastRunAt: null,
      },
    };

    this.#routines.delete(id);
    this.#routines.set(id, record);
    if (!options.skipPersist) {
      try {
        this.#persistToDisk();
      } catch (err) {
        if (snapshotBefore) this.#routines = new Map(snapshotBefore);
        throw err;
      }
    }
    return structuredClone(record);
  }

  get(id) {
    let canon;
    try {
      canon = canonicalRoutineId(id);
    } catch {
      return null;
    }
    const rec = this.#routines.get(canon);
    return rec ? structuredClone(rec) : null;
  }

  list() {
    return [...this.#routines.values()].map((r) => ({
      id: r.id,
      name: r.name,
      description: r.description,
      urlPattern: r.urlPattern,
      cookieStoreId: r.cookieStoreId,
      version: r.version,
      stepCount: r.steps.length,
      revisionCount: r.revisions.length,
      updatedAt: r.updatedAt,
      stats: { ...r.stats },
    }));
  }

  delete(id) {
    let canon;
    try {
      canon = canonicalRoutineId(id);
    } catch {
      return { id: String(id ?? ''), deleted: false };
    }
    const snapshotBefore = this.#filePath ? [...this.#routines.entries()] : null;
    const deleted = this.#routines.delete(canon);
    if (deleted) {
      try {
        this.#persistToDisk();
      } catch (err) {
        if (snapshotBefore) this.#routines = new Map(snapshotBefore);
        throw err;
      }
    }
    return { id: canon, deleted };
  }

  /**
   * Optimistically commit verified self-heal patches as a single versioned revision.
   * Requires exact `expectedVersion`, `expectedIncarnationId`, and matching `step.id` for every patch
   * so concurrent edits OR delete-and-recreate incarnation resets never silently corrupt a routine!
   */
  patchStepsBatch(routineId, expectedVersion, patches, expectedIncarnationId = null) {
    if (!Array.isArray(patches) || patches.length === 0) return null;
    const rec = this.#routines.get(canonicalRoutineId(routineId));
    if (!rec) {
      const err = new Error(`Routine "${routineId}" no longer exists`);
      err.rpcCode = ERROR_CODES.ROUTINE_STEP_FAILED;
      throw err;
    }
    if (expectedIncarnationId && rec.incarnationId !== expectedIncarnationId) {
      const err = new Error(`Routine "${routineId}" was recreated with a new incarnation; self-heal patch aborted`);
      err.rpcCode = ERROR_CODES.ROUTINE_STEP_FAILED;
      throw err;
    }
    if (rec.version !== expectedVersion) {
      const err = new Error(`Routine "${routineId}" changed concurrently (expected v${expectedVersion}, current v${rec.version}); self-heal patch aborted`);
      err.rpcCode = ERROR_CODES.ROUTINE_STEP_FAILED;
      throw err;
    }
    const nextSteps = structuredClone(rec.steps);
    const summaryParts = [];
    for (const p of patches) {
      const targetStep = nextSteps[p.stepIndex];
      if (!targetStep || targetStep.id !== p.stepId) {
        const err = new Error(`Step identity mismatch at index ${p.stepIndex} (expected "${p.stepId}")`);
        err.rpcCode = ERROR_CODES.ROUTINE_STEP_FAILED;
        throw err;
      }
      nextSteps[p.stepIndex] = {
        ...targetStep,
        anchor: {
          ...targetStep.anchor,
          ...p.updatedAnchor,
          destructive: Boolean(targetStep.anchor?.destructive || p.updatedAnchor.destructive),
          isPassword: Boolean(targetStep.anchor?.isPassword),
        },
      };
      summaryParts.push(`step ${p.stepIndex + 1}: ${String(p.healReason ?? '').slice(0, 60)}`);
    }
    return this.save(
      { ...rec, steps: nextSteps },
      { reason: `verified self-heal (${summaryParts.join('; ').slice(0, 150)})` },
    );
  }

  rollback(routineId, targetVersion = undefined) {
    const rec = this.#routines.get(canonicalRoutineId(routineId));
    if (!rec) throw new Error(`Unknown routine: ${routineId}`);
    if (rec.revisions.length === 0) {
      throw new Error(`Routine "${routineId}" has no prior revisions to roll back to`);
    }
    const rev = targetVersion !== undefined
      ? rec.revisions.find(r => r.version === Number(targetVersion))
      : rec.revisions[rec.revisions.length - 1];
    if (!rev) {
      throw new Error(`Routine "${routineId}" has no revision v${targetVersion}`);
    }
    return this.save(
      { ...rec, steps: structuredClone(rev.steps) },
      { reason: `rollback to v${rev.version}` },
    );
  }

  recordRunTelemetry(routineId, { succeeded, heals, tokensSaved, llmTurnsAvoided }, expectedIncarnationId = null, expectedVersion = null) {
    let canon;
    try { canon = canonicalRoutineId(routineId); } catch { return; }
    const rec = this.#routines.get(canon);
    if (!rec) return;
    if (expectedIncarnationId && rec.incarnationId !== expectedIncarnationId) return;
    if (expectedVersion !== null && expectedVersion !== undefined && rec.version !== expectedVersion) return;
    const prevStats = { ...rec.stats };
    rec.stats.runsTotal++;
    if (succeeded) rec.stats.runsSucceeded++;
    rec.stats.healsTotal += heals;
    rec.stats.tokensSavedTotal += tokensSaved;
    rec.stats.llmTurnsAvoidedTotal += llmTurnsAvoided;
    rec.stats.lastRunAt = new Date().toISOString();
    try {
      this.#persistToDisk();
    } catch (err) {
      rec.stats = prevStats;
      throw err;
    }
  }

  stats() {
    let totalRevisions = 0;
    let totalTokensSaved = 0;
    let totalHeals = 0;
    for (const r of this.#routines.values()) {
      totalRevisions += r.revisions.length;
      totalTokensSaved += r.stats.tokensSavedTotal;
      totalHeals += r.stats.healsTotal;
    }
    return {
      storedRoutines: this.#routines.size,
      maxRoutines: this.#maxRoutines,
      totalRevisions,
      totalTokensSaved,
      totalHeals,
    };
  }
}
