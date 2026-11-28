/**
 * Bounded Action Trace Recorder, Automatic Pattern Miner, & Routine Compiler.
 *
 * Security & Correctness Invariants:
 *  - Scrubs password `fill` values AND suppresses printable `pressKey` characters on password controls
 *    before inserting events into passive ring OR active recording buffers.
 *  - Records metadata-only `read` and `harExport` steps (zero response bodies or headers).
 *  - Partitions passive trace streams strictly by `(cookieStoreId, tabId)` when mining repeated
 *    workflows (`suggestRoutines`), and includes container + per-step URL pattern in grouping keys
 *    so events from different tabs or containers can NEVER merge into one routine proposal.
 */

import { clampFiniteInt, ERROR_CODES } from '../protocol/schema.mjs';
import { createSemanticAnchor, generalizeUrlPattern, normalizeText, sanitizeUrlForStorage } from './anchor.mjs';
import { NON_TEXT_CONTROL_KEYS } from './store.mjs';

const MAX_PASSIVE_EVENTS = 400;
const MAX_ACTIVE_RECORDING_STEPS = 50;
const MAX_ACTIVE_RECORDINGS = 16;

function signatureForEvent(ev) {
  const pat = ev.urlPattern || '';
  if (ev.kind === 'navigate') return `nav:${pat}`;
  if (ev.kind === 'act') {
    if (ev.action === 'scroll') return `${pat}:act:scroll`;
    const role = ev.anchor?.role ?? '';
    const label = normalizeText(ev.anchor?.label ?? '').slice(0, 48);
    const name = (ev.anchor?.name ?? '').toLowerCase();
    return `${pat}:act:${ev.action}:${role}:${name || label}`;
  }
  return `${pat}:${ev.kind}`;
}

function deriveParamName(anchor, fallbackIndex) {
  const raw = anchor?.name || anchor?.label || `input${fallbackIndex}`;
  const clean = String(raw)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32);
  return clean || `param_${fallbackIndex}`;
}

export class RoutineTraceCompiler {
  #maxPassiveEvents;
  #passiveEvents = [];
  #passiveHead = 0;
  #traceEpoch = 0;
  #suggestCache = null; // { key, epoch, result }
  #activeRecordings = new Map(); // slotKey (`cookieStoreId` or '*') -> recording (bounded at 16)
  #nextRecordingIdx = 1;

  constructor(options = {}) {
    this.#maxPassiveEvents = clampFiniteInt(options.maxPassiveEvents, MAX_PASSIVE_EVENTS, 20, 2000, 'maxPassiveEvents');
  }

  get isRecording() {
    return this.#activeRecordings.size > 0;
  }

  startRecording(options = {}, allowedContainers = null) {
    const id = String(options.id ?? `rec-${this.#nextRecordingIdx++}`).replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 64);
    let pinnedStoreId = options.cookieStoreId ? String(options.cookieStoreId).slice(0, 64) : null;

    if (Array.isArray(allowedContainers)) {
      if (!pinnedStoreId) {
        if (allowedContainers.length === 1) {
          pinnedStoreId = allowedContainers[0];
        } else {
          const err = new Error('Multi-container scoped sessions must specify an explicit cookieStoreId when starting a recording');
          err.rpcCode = ERROR_CODES.INVALID_PARAMS;
          throw err;
        }
      }
      if (!allowedContainers.includes(pinnedStoreId)) {
        const err = new Error(`Recording container "${pinnedStoreId}" is outside session scope`);
        err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
        throw err;
      }
    }

    const slotKey = pinnedStoreId ?? '*';
    if (!this.#activeRecordings.has(slotKey) && this.#activeRecordings.size >= MAX_ACTIVE_RECORDINGS) {
      const err = new Error(`Active recording cap (${MAX_ACTIVE_RECORDINGS}) reached; stop an existing recording first`);
      err.rpcCode = ERROR_CODES.MEMORY_LIMIT_EXCEEDED;
      throw err;
    }

    const rec = {
      slotKey,
      id,
      name: String(options.name ?? id).slice(0, 120),
      description: String(options.description ?? '').slice(0, 280),
      tabId: Number.isInteger(options.tabId) ? options.tabId : null,
      cookieStoreId: pinnedStoreId,
      inferredStoreId: pinnedStoreId, // Pins unscoped recordings to one container on first event so steps never cross-blend
      startedAt: new Date().toISOString(),
      events: [],
    };
    this.#activeRecordings.set(slotKey, rec);
    return {
      recording: true,
      id: rec.id,
      name: rec.name,
      tabId: rec.tabId,
      cookieStoreId: rec.cookieStoreId,
    };
  }

  #resolveRecordingSlot(options = {}, allowedContainers = null) {
    const allowedSet = Array.isArray(allowedContainers) ? new Set(allowedContainers) : null;
    const requestedStore = options.cookieStoreId ? String(options.cookieStoreId).slice(0, 64) : null;
    const requestedId = options.id ? String(options.id).slice(0, 64) : null;

    if (requestedStore) {
      if (allowedSet && !allowedSet.has(requestedStore)) {
        const err = new Error(`Recording container "${requestedStore}" is outside session scope`);
        err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
        throw err;
      }
      return this.#activeRecordings.get(requestedStore) ?? null;
    }

    if (requestedId) {
      for (const rec of this.#activeRecordings.values()) {
        if (rec.id === requestedId) {
          if (allowedSet && (!rec.cookieStoreId || !allowedSet.has(rec.cookieStoreId))) {
            const err = new Error(`Recording "${requestedId}" belongs to container "${rec.cookieStoreId ?? 'unscoped'}" outside session scope`);
            err.rpcCode = ERROR_CODES.PERMISSION_DENIED;
            throw err;
          }
          return rec;
        }
      }
      return null;
    }

    const visible = [...this.#activeRecordings.values()].filter(rec =>
      !allowedSet || (Boolean(rec.cookieStoreId) && allowedSet.has(rec.cookieStoreId)),
    );
    if (visible.length === 0) return null;
    if (visible.length > 1) {
      const err = new Error('Multiple active recordings exist in scope; specify cookieStoreId or id to stop a specific recording');
      err.rpcCode = ERROR_CODES.INVALID_PARAMS;
      throw err;
    }
    return visible[0];
  }

  /**
   * Peek and compile the authorized recording BEFORE committing removal, allowing callers
   * to authorize destination upsert before state is cleared.
   */
  previewStopRecording(options = {}, allowedContainers = null) {
    const rec = this.#resolveRecordingSlot(options, allowedContainers);
    if (!rec) {
      return { slotKey: null, compiled: null, stepCount: 0 };
    }
    if (rec.events.length === 0) {
      return { slotKey: rec.slotKey, compiled: null, stepCount: 0 };
    }
    const effectiveStoreId = rec.cookieStoreId ?? rec.inferredStoreId ?? rec.events[0]?.cookieStoreId ?? null;
    const compiled = this.compileEvents(rec.events, {
      id: rec.id,
      name: rec.name,
      description: rec.description || `Recorded ${rec.events.length}-step workflow`,
      cookieStoreId: effectiveStoreId,
    });
    return { slotKey: rec.slotKey, compiled, stepCount: compiled.steps.length };
  }

  commitStopRecording(slotKey) {
    if (slotKey !== null && slotKey !== undefined) {
      this.#activeRecordings.delete(slotKey);
    }
  }

  stopRecording(options = {}, allowedContainers = null) {
    const preview = this.previewStopRecording(options, allowedContainers);
    this.commitStopRecording(preview.slotKey);
    return { recording: false, compiled: preview.compiled, stepCount: preview.stepCount };
  }

  /**
   * Observe a completed browser action (from simulator OR live bridge).
   * Password values AND printable keys typed into password controls are suppressed on ingestion.
   */
  observeEvent(raw) {
    if (!raw || !raw.kind) return;
    const isPassword = Boolean(raw.redacted || raw.sensitive || raw.node?.redacted || raw.node?.inputType === 'password' || raw.anchor?.isPassword);

    // Suppress printable keystrokes on password controls BEFORE inserting into any trace buffer!
    let safeKey;
    if (raw.key !== undefined) {
      const k = String(raw.key).slice(0, 32);
      if (isPassword && !NON_TEXT_CONTROL_KEYS.has(k)) {
        // Convert sensitive printable keystrokes into a redacted parameterized entry or drop
        return;
      }
      safeKey = k;
    }

    const anchor = raw.node ? createSemanticAnchor(raw.node, raw.snapshot ?? null) : (raw.anchor ?? null);
    if (anchor && isPassword) anchor.isPassword = true;

    const safeUrl = raw.url ? sanitizeUrlForStorage(raw.url) : '';
    const storeId = raw.cookieStoreId ? String(raw.cookieStoreId).slice(0, 64) : null;
    if (!storeId) return; // Never mis-attribute an unknown-container event to firefox-default!
    const ev = {
      ts: Date.now(),
      tabId: Number.isInteger(raw.tabId) ? raw.tabId : null,
      cookieStoreId: storeId,
      url: safeUrl,
      urlPattern: safeUrl ? generalizeUrlPattern(safeUrl) : '',
      kind: String(raw.kind),
      ...(raw.action ? { action: String(raw.action) } : {}),
      ...(anchor ? { anchor } : {}),
      ...(raw.deltaY !== undefined ? { deltaY: raw.deltaY } : {}),
      ...(safeKey !== undefined ? { key: safeKey } : {}),
      ...(!isPassword && raw.value !== undefined ? { value: String(raw.value).slice(0, 256) } : {}),
      ...(isPassword ? { redacted: true } : {}),
    };

    this.#passiveEvents.push(ev);
    this.#traceEpoch++;
    const activeLen = this.#passiveEvents.length - this.#passiveHead;
    if (activeLen > this.#maxPassiveEvents) {
      this.#passiveEvents[this.#passiveHead] = undefined;
      this.#passiveHead++;
      if (this.#passiveHead > 64 && this.#passiveHead * 2 >= this.#passiveEvents.length) {
        this.#passiveEvents = this.#passiveEvents.slice(this.#passiveHead);
        this.#passiveHead = 0;
      }
    }

    for (const rec of this.#activeRecordings.values()) {
      if (rec.events.length >= MAX_ACTIVE_RECORDING_STEPS) continue;
      if (rec.tabId !== null && ev.tabId !== rec.tabId) continue;
      if (rec.cookieStoreId) {
        if (ev.cookieStoreId !== rec.cookieStoreId) continue;
      } else if (rec.inferredStoreId) {
        if (ev.cookieStoreId !== rec.inferredStoreId) continue;
      } else {
        rec.inferredStoreId = ev.cookieStoreId;
      }
      rec.events.push(ev);
    }
  }

  compileEvents(events, options = {}) {
    const variants = Array.isArray(options.variants) ? options.variants : [events];
    const usedParams = new Set();
    const steps = [];
    let firstUrlPattern = '';

    for (let i = 0; i < events.length && steps.length < MAX_ACTIVE_RECORDING_STEPS; i++) {
      const ev = events[i];
      if (!firstUrlPattern && ev.urlPattern) firstUrlPattern = ev.urlPattern;

      if (ev.kind === 'navigate') {
        steps.push({ id: `s${steps.length + 1}`, kind: 'navigate', url: ev.url });
      } else if (ev.kind === 'act') {
        if (ev.action === 'scroll') {
          steps.push({
            id: `s${steps.length + 1}`,
            kind: 'act',
            action: 'scroll',
            deltaY: ev.deltaY ?? 480,
            ...(ev.urlPattern ? { urlPattern: ev.urlPattern } : {}),
          });
        } else if (ev.anchor) {
          const step = {
            id: `s${steps.length + 1}`,
            kind: 'act',
            action: ev.action,
            anchor: structuredClone(ev.anchor),
            ...(ev.urlPattern ? { urlPattern: ev.urlPattern } : {}),
          };
          if (ev.action === 'fill' || ev.action === 'select') {
            if (ev.redacted || ev.anchor.isPassword) {
              step.valueParam = 'secret';
            } else {
              const vals = new Set(variants.map(v => v[i]?.value).filter(x => x !== undefined));
              if (vals.size > 1 || options.parameterizeAllInputs) {
                let pname = deriveParamName(ev.anchor, steps.length + 1);
                while (usedParams.has(pname)) pname = `${pname}_${steps.length + 1}`;
                usedParams.add(pname);
                step.valueParam = pname;
                if (ev.value !== undefined) step.defaultValue = ev.value;
              } else if (ev.value !== undefined) {
                step.value = ev.value;
              }
            }
          } else if (ev.action === 'pressKey') {
            const k = ev.key ?? 'Enter';
            if ((ev.redacted || ev.anchor.isPassword) && !NON_TEXT_CONTROL_KEYS.has(k)) {
              continue;
            }
            step.key = k;
          }
          steps.push(step);
        }
      } else if (ev.kind === 'read') {
        steps.push({
          id: `s${steps.length + 1}`,
          kind: 'read',
          maxChars: 12_000,
          outputKey: `read_${steps.length + 1}`,
          ...(ev.urlPattern ? { urlPattern: ev.urlPattern } : {}),
        });
      } else if (ev.kind === 'harExport') {
        steps.push({
          id: `s${steps.length + 1}`,
          kind: 'harExport',
          scrubSecrets: true,
          outputKey: `har_${steps.length + 1}`,
          ...(ev.urlPattern ? { urlPattern: ev.urlPattern } : {}),
        });
      }
    }

    const id = String(options.id ?? `routine-${Date.now().toString(36)}`).replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 64);
    return {
      id,
      name: String(options.name ?? id).slice(0, 120),
      description: String(options.description ?? 'Compiled procedural routine').slice(0, 280),
      urlPattern: String(options.urlPattern ?? firstUrlPattern).slice(0, 256),
      cookieStoreId: options.cookieStoreId ?? events[0]?.cookieStoreId ?? null,
      steps,
    };
  }

  /**
   * Mine repeated workflows strictly WITHIN individual `(cookieStoreId, tabId)` streams,
   * grouping identical `(cookieStoreId, per-step urlPattern + action signature)` sequences
   * across >= `minOccurrences` distinct non-overlapping runs!
   */
  suggestRoutines(options = {}) {
    const minOccurrences = clampFiniteInt(options.minOccurrences, 2, 2, 20, 'minOccurrences');
    const minSteps = clampFiniteInt(options.minSteps, 2, 2, 8, 'minSteps');
    const maxSuggestions = clampFiniteInt(options.maxSuggestions, 5, 1, 20, 'maxSuggestions');
    const allowedContainerIds = Array.isArray(options.allowedContainerIds) ? new Set(options.allowedContainerIds) : null;
    const cacheKey = `${minOccurrences}|${minSteps}|${maxSuggestions}|${allowedContainerIds ? [...allowedContainerIds].sort().join(',') : '*'}`;
    if (this.#suggestCache && this.#suggestCache.epoch === this.#traceEpoch && this.#suggestCache.key === cacheKey) {
      return structuredClone(this.#suggestCache.result);
    }

    // Partition events strictly by (cookieStoreId, tabId) so unrelated tabs NEVER blend into one window!
    const streams = new Map(); // `${cookieStoreId}::${tabId}` -> event[]
    for (let i = this.#passiveHead; i < this.#passiveEvents.length; i++) {
      const ev = this.#passiveEvents[i];
      if (!ev) continue;
      if (allowedContainerIds && !allowedContainerIds.has(ev.cookieStoreId)) continue;
      const streamKey = `${ev.cookieStoreId}::${ev.tabId ?? 'none'}`;
      let arr = streams.get(streamKey);
      if (!arr) {
        arr = [];
        streams.set(streamKey, arr);
      }
      arr.push(ev);
    }

    const candidates = new Map(); // sigKey -> { sig, cookieStoreId, urlPattern, length, occurrences: [] }
    for (const [streamKey, streamEvents] of streams.entries()) {
      const maxLen = Math.min(8, streamEvents.length);
      for (let len = maxLen; len >= minSteps; len--) {
        const lastIdxBySig = new Map();
        for (let start = 0; start <= streamEvents.length - len; start++) {
          const slice = streamEvents.slice(start, start + len);
          const storeId = slice[0].cookieStoreId;
          const urlPat = slice[0].urlPattern || '';
          const stepSig = slice.map(signatureForEvent).join(' -> ');
          const sig = `${storeId}||${stepSig}`;
          const prevStart = lastIdxBySig.get(sig);
          if (prevStart !== undefined && start < prevStart + len) continue; // Non-overlapping within stream
          lastIdxBySig.set(sig, start);

          let bucket = candidates.get(sig);
          if (!bucket) {
            bucket = { sig, stepSig, cookieStoreId: storeId, urlPattern: urlPat, length: len, occurrences: [], streamsSeen: new Set() };
            candidates.set(sig, bucket);
          }
          bucket.occurrences.push(slice);
          bucket.streamsSeen.add(streamKey);
        }
      }
    }

    const qualified = [...candidates.values()]
      .filter(b => b.occurrences.length >= minOccurrences)
      .sort((a, b) => (b.length * b.occurrences.length) - (a.length * a.occurrences.length));

    const chosenSigs = [];
    const suggestions = [];
    for (const item of qualified) {
      if (suggestions.length >= maxSuggestions) break;
      const dedupeKey = `${item.cookieStoreId}||${item.stepSig}`;
      if (chosenSigs.some(prev => prev.startsWith(`${item.cookieStoreId}||`) && prev.includes(item.stepSig))) continue;
      chosenSigs.push(dedupeKey);

      const first = item.occurrences[0];
      const slugBase = (item.urlPattern.replace(/^https?:\/\//, '').replace(/[^a-zA-Z0-9]+/g, '-').slice(0, 28) || 'site').replace(/^-|-$/g, '');
      const proposed = this.compileEvents(first, {
        id: `auto-${slugBase}-${suggestions.length + 1}`,
        name: `Auto-detected ${item.length}-step workflow on ${item.urlPattern || 'page'}`,
        description: `Detected ${item.occurrences.length} repeated executions in ${item.cookieStoreId}; varying inputs auto-parameterized.`,
        urlPattern: item.urlPattern,
        cookieStoreId: item.cookieStoreId,
        variants: item.occurrences,
      });

      const parameterizedArgs = proposed.steps
        .map(s => s.valueParam)
        .filter(Boolean);

      suggestions.push({
        occurrences: item.occurrences.length,
        stepCount: item.length,
        cookieStoreId: item.cookieStoreId,
        urlPattern: item.urlPattern,
        estimatedTokensSavedPerRun: item.length * 420,
        parameterizedArgs,
        proposedRoutine: proposed,
      });
    }
    this.#suggestCache = { key: cacheKey, epoch: this.#traceEpoch, result: structuredClone(suggestions) };
    return suggestions;
  }

  stats() {
    let totalRecordingSteps = 0;
    for (const rec of this.#activeRecordings.values()) totalRecordingSteps += rec.events.length;
    return {
      bufferedTraceEvents: this.#passiveEvents.length - this.#passiveHead,
      maxPassiveEvents: this.#maxPassiveEvents,
      recordingActive: this.#activeRecordings.size > 0,
      activeRecordings: this.#activeRecordings.size,
      recordingSteps: totalRecordingSteps,
    };
  }
}
