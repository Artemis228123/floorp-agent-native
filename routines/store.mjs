/**
 * Bounded Procedural Routine Store with Versioned Self-Heal Revision History & Rollback.
 *
 * Security & Memory Invariants:
 *  - Prototype-safe Map storage (never indexes plain objects with untrusted routine IDs)
 *  - Hard caps: maxRoutines (100), maxStepsPerRoutine (50), maxRevisionsPerRoutine (10)
 *  - Strictly rejects or scrubs literal secret values on password steps before storing/persisting
 *  - Zero implicit disk writes; optional explicit `filePath` uses atomic temp+rename persistence
 */

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { clampFiniteInt } from '../protocol/schema.mjs';
import { isDestructiveLabel } from './anchor.mjs';

export const MAX_ROUTINES = 100;
export const MAX_STEPS_PER_ROUTINE = 50;
export const MAX_REVISIONS_PER_ROUTINE = 10;

const VALID_STEP_KINDS = new Set(['navigate', 'act', 'waitFor', 'read', 'snapshot', 'harExport', 'assert']);
const VALID_ACT_TYPES = new Set(['click', 'fill', 'select', 'check', 'uncheck', 'pressKey', 'scroll']);

function sanitizeId(rawId) {
  const clean = String(rawId ?? '').trim().replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 64);
  if (!clean || clean === '__proto__' || clean === 'constructor' || clean === 'prototype') {
    throw new TypeError(`Invalid routine id: "${String(rawId ?? '')}"`);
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

  if (kind === 'navigate') {
    step.url = String(rawStep.url ?? '').slice(0, 512);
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
        destructive: Boolean(a.destructive ?? isDestructiveLabel(a.label)),
        isPassword,
      };
      // SECURITY: Never store raw secret strings on password steps! Force runtime param placeholder.
      if (action === 'fill') {
        if (isPassword) {
          step.valueParam = typeof rawStep.valueParam === 'string' && rawStep.valueParam.trim()
            ? rawStep.valueParam.trim().slice(0, 48)
            : 'secret';
        } else if (typeof rawStep.valueParam === 'string' && rawStep.valueParam.trim()) {
          step.valueParam = rawStep.valueParam.trim().slice(0, 48);
          if (rawStep.defaultValue !== undefined) step.defaultValue = String(rawStep.defaultValue).slice(0, 256);
        } else if (rawStep.value !== undefined) {
          step.value = String(rawStep.value).slice(0, 512);
        }
      } else if (action === 'select') {
        if (typeof rawStep.valueParam === 'string' && rawStep.valueParam.trim()) {
          step.valueParam = rawStep.valueParam.trim().slice(0, 48);
          if (rawStep.defaultValue !== undefined) step.defaultValue = String(rawStep.defaultValue).slice(0, 128);
        } else if (rawStep.value !== undefined) {
          step.value = String(rawStep.value).slice(0, 256);
        }
      } else if (action === 'pressKey') {
        step.key = String(rawStep.key ?? 'Enter').slice(0, 32);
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
    if (rawStep.outputKey) step.outputKey = String(rawStep.outputKey).slice(0, 48);
  } else if (kind === 'snapshot') {
    step.maxNodes = clampFiniteInt(rawStep.maxNodes, 200, 1, 500, 'maxNodes');
    if (rawStep.outputKey) step.outputKey = String(rawStep.outputKey).slice(0, 48);
  } else if (kind === 'harExport') {
    step.scrubSecrets = rawStep.scrubSecrets !== false; // Default scrubbed!
    step.maxBytes = clampFiniteInt(rawStep.maxBytes, 128 * 1024, 4096, 900 * 1024, 'maxBytes');
    if (rawStep.outputKey) step.outputKey = String(rawStep.outputKey).slice(0, 48);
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
  #routines = new Map(); // id -> routineRecord

  constructor(options = {}) {
    this.#maxRoutines = clampFiniteInt(options.maxRoutines, MAX_ROUTINES, 4, 500, 'maxRoutines');
    this.#maxSteps = clampFiniteInt(options.maxStepsPerRoutine, MAX_STEPS_PER_ROUTINE, 1, 200, 'maxStepsPerRoutine');
    this.#maxRevisions = clampFiniteInt(options.maxRevisionsPerRoutine, MAX_REVISIONS_PER_ROUTINE, 1, 50, 'maxRevisionsPerRoutine');
    this.#filePath = typeof options.filePath === 'string' && options.filePath.trim() ? path.resolve(options.filePath) : null;
    if (this.#filePath && existsSync(this.#filePath)) {
      this.#loadFromDisk();
    }
  }

  #loadFromDisk() {
    try {
      const parsed = JSON.parse(readFileSync(this.#filePath, 'utf8'));
      const list = Array.isArray(parsed?.routines) ? parsed.routines : [];
      for (const item of list.slice(0, this.#maxRoutines)) {
        try {
          this.save(item, { skipPersist: true, reason: 'disk-load' });
        } catch {
          // Skip invalid entry on load
        }
      }
    } catch {
      // Ignore corrupt/unreadable optional persistence file
    }
  }

  #persistToDisk() {
    if (!this.#filePath) return;
    mkdirSync(path.dirname(this.#filePath), { recursive: true });
    const tmp = `${this.#filePath}.${process.pid}.tmp`;
    const payload = JSON.stringify({
      version: '1.3.0',
      updatedAt: new Date().toISOString(),
      routines: [...this.#routines.values()],
    }, null, 2);
    writeFileSync(tmp, payload, 'utf8');
    renameSync(tmp, this.#filePath);
  }

  save(rawRoutine, options = {}) {
    if (!rawRoutine || typeof rawRoutine !== 'object' || Array.isArray(rawRoutine)) {
      throw new TypeError('Routine definition must be an object');
    }
    const id = sanitizeId(rawRoutine.id);
    const name = String(rawRoutine.name ?? id).trim().slice(0, 120);
    const rawSteps = Array.isArray(rawRoutine.steps) ? rawRoutine.steps : [];
    if (rawSteps.length === 0) {
      throw new TypeError('Routine must contain at least 1 step');
    }
    if (rawSteps.length > this.#maxSteps) {
      throw new RangeError(`Routine step count (${rawSteps.length}) exceeds cap (${this.#maxSteps})`);
    }
    const steps = rawSteps.map((s, i) => sanitizeStep(s, i));
    const existing = this.#routines.get(id);

    if (!existing && this.#routines.size >= this.#maxRoutines) {
      // Evict oldest routine by updatedAt to enforce strict memory bound
      const oldestKey = this.#routines.keys().next().value;
      if (oldestKey) this.#routines.delete(oldestKey);
    }

    const now = new Date().toISOString();
    const version = existing ? existing.version + 1 : 1;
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
      name,
      description: String(rawRoutine.description ?? '').slice(0, 280),
      urlPattern: String(rawRoutine.urlPattern ?? '').slice(0, 256),
      cookieStoreId: rawRoutine.cookieStoreId ? String(rawRoutine.cookieStoreId).slice(0, 64) : null,
      version,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      steps,
      revisions,
      stats: existing?.stats ?? {
        runsTotal: 0,
        runsSucceeded: 0,
        healsTotal: 0,
        tokensSavedTotal: 0,
        llmTurnsAvoidedTotal: 0,
        lastRunAt: null,
      },
    };

    // Refresh insertion order for bounded LRU eviction
    this.#routines.delete(id);
    this.#routines.set(id, record);
    if (!options.skipPersist) this.#persistToDisk();
    return structuredClone(record);
  }

  get(id) {
    const rec = this.#routines.get(String(id ?? ''));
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
    const deleted = this.#routines.delete(String(id ?? ''));
    if (deleted) this.#persistToDisk();
    return { id: String(id ?? ''), deleted };
  }

  /**
   * Atomically patch a single step's semantic anchor after a verified self-heal,
   * preserving the prior revision for one-command rollback.
   */
  patchStepAnchor(routineId, stepIndex, updatedAnchor, healReason) {
    const rec = this.#routines.get(String(routineId ?? ''));
    if (!rec || !rec.steps[stepIndex]) return null;
    const nextSteps = structuredClone(rec.steps);
    nextSteps[stepIndex] = {
      ...nextSteps[stepIndex],
      anchor: {
        ...nextSteps[stepIndex].anchor,
        ...updatedAnchor,
        // Never clear destructive flag automatically on self-heal
        destructive: Boolean(nextSteps[stepIndex].anchor?.destructive || updatedAnchor.destructive),
      },
    };
    return this.save(
      { ...rec, steps: nextSteps },
      { reason: `self-heal step ${stepIndex + 1}: ${String(healReason ?? '').slice(0, 120)}` },
    );
  }

  rollback(routineId, targetVersion = undefined) {
    const rec = this.#routines.get(String(routineId ?? ''));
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

  recordRunTelemetry(routineId, { succeeded, heals, tokensSaved, llmTurnsAvoided }) {
    const rec = this.#routines.get(String(routineId ?? ''));
    if (!rec) return;
    rec.stats.runsTotal++;
    if (succeeded) rec.stats.runsSucceeded++;
    rec.stats.healsTotal += heals;
    rec.stats.tokensSavedTotal += tokensSaved;
    rec.stats.llmTurnsAvoidedTotal += llmTurnsAvoided;
    rec.stats.lastRunAt = new Date().toISOString();
    this.#persistToDisk();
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
