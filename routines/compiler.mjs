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

import { clampFiniteInt } from '../protocol/schema.mjs';
import { createSemanticAnchor, generalizeUrlPattern, normalizeText } from './anchor.mjs';
import { NON_TEXT_CONTROL_KEYS } from './store.mjs';

const MAX_PASSIVE_EVENTS = 400;
const MAX_ACTIVE_RECORDING_STEPS = 50;
const SENSITIVE_QUERY_PARAM_RE = /(?:^|[_-])(token|key|secret|password|passwd|auth|code|session|sig|signature|apikey|jwt)$/i;

function scrubUrlQuery(rawUrl) {
  if (!rawUrl) return '';
  const str = String(rawUrl).slice(0, 512);
  try {
    const u = new URL(str);
    let mutated = false;
    for (const k of [...u.searchParams.keys()]) {
      if (SENSITIVE_QUERY_PARAM_RE.test(k)) {
        u.searchParams.delete(k);
        mutated = true;
      }
    }
    return mutated ? u.toString().slice(0, 512) : str;
  } catch {
    return str;
  }
}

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
  #activeRecording = null;
  #nextRecordingIdx = 1;

  constructor(options = {}) {
    this.#maxPassiveEvents = clampFiniteInt(options.maxPassiveEvents, MAX_PASSIVE_EVENTS, 20, 2000, 'maxPassiveEvents');
  }

  get isRecording() {
    return Boolean(this.#activeRecording);
  }

  startRecording(options = {}, allowedContainers = null) {
    const id = String(options.id ?? `rec-${this.#nextRecordingIdx++}`).replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 64);
    const allowedSet = Array.isArray(allowedContainers) ? new Set(allowedContainers) : null;
    this.#activeRecording = {
      id,
      name: String(options.name ?? id).slice(0, 120),
      description: String(options.description ?? '').slice(0, 280),
      tabId: Number.isInteger(options.tabId) ? options.tabId : null,
      cookieStoreId: options.cookieStoreId ? String(options.cookieStoreId).slice(0, 64) : null,
      allowedContainers: allowedSet,
      startedAt: new Date().toISOString(),
      events: [],
    };
    return {
      recording: true,
      id: this.#activeRecording.id,
      name: this.#activeRecording.name,
      tabId: this.#activeRecording.tabId,
      cookieStoreId: this.#activeRecording.cookieStoreId,
    };
  }

  stopRecording(allowedContainers = null) {
    if (!this.#activeRecording) {
      return { recording: false, compiled: null, stepCount: 0 };
    }
    const rec = this.#activeRecording;
    this.#activeRecording = null;
    const allowedSet = Array.isArray(allowedContainers) ? new Set(allowedContainers) : rec.allowedContainers;
    const filteredEvents = allowedSet
      ? rec.events.filter(ev => allowedSet.has(ev.cookieStoreId))
      : rec.events;
    if (filteredEvents.length === 0) {
      return { recording: false, compiled: null, stepCount: 0 };
    }
    const effectiveStoreId = rec.cookieStoreId ?? filteredEvents[0]?.cookieStoreId ?? (allowedContainers?.[0] ?? null);
    const compiled = this.compileEvents(filteredEvents, {
      id: rec.id,
      name: rec.name,
      description: rec.description || `Recorded ${filteredEvents.length}-step workflow`,
      cookieStoreId: effectiveStoreId,
    });
    return { recording: false, compiled, stepCount: compiled.steps.length };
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

    const safeUrl = raw.url ? scrubUrlQuery(raw.url) : '';
    const ev = {
      ts: Date.now(),
      tabId: Number.isInteger(raw.tabId) ? raw.tabId : null,
      cookieStoreId: raw.cookieStoreId ? String(raw.cookieStoreId).slice(0, 64) : 'firefox-default',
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

    if (this.#activeRecording && this.#activeRecording.events.length < MAX_ACTIVE_RECORDING_STEPS) {
      const matchesTab = this.#activeRecording.tabId === null || ev.tabId === this.#activeRecording.tabId;
      const matchesStore = !this.#activeRecording.cookieStoreId || ev.cookieStoreId === this.#activeRecording.cookieStoreId;
      const matchesScope = !this.#activeRecording.allowedContainers || this.#activeRecording.allowedContainers.has(ev.cookieStoreId);
      if (matchesTab && matchesStore && matchesScope) {
        this.#activeRecording.events.push(ev);
      }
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
    return {
      bufferedTraceEvents: this.#passiveEvents.length - this.#passiveHead,
      maxPassiveEvents: this.#maxPassiveEvents,
      recordingActive: Boolean(this.#activeRecording),
      recordingSteps: this.#activeRecording?.events.length ?? 0,
    };
  }
}
