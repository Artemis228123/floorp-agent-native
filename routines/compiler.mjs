/**
 * Bounded Action Trace Recorder, Automatic Pattern Miner, & Routine Compiler.
 *
 * Powers "automation of automations":
 *  1. Observes live agent actions (`tabs.navigate`, `page.act`, `page.read`, `har.export`)
 *     inside a bounded ring buffer (zero unbounded growth, automatic password redaction!).
 *  2. Supports explicit recording sessions (`recordStart` -> `recordStop` -> auto-compile).
 *  3. Mines passive action traces for repeated workflows on the same origin/path signature
 *     across >= 2 runs, automatically parameterizing varying `fill`/`select` inputs
 *     (`{{param1}}`) and proposing ready-to-compile zero-LLM routines (`suggest()`).
 */

import { clampFiniteInt } from '../protocol/schema.mjs';
import { createSemanticAnchor, generalizeUrlPattern, normalizeText } from './anchor.mjs';

const MAX_PASSIVE_EVENTS = 400;
const MAX_ACTIVE_RECORDING_STEPS = 50;

function signatureForEvent(ev) {
  if (ev.kind === 'navigate') return `nav:${generalizeUrlPattern(ev.url)}`;
  if (ev.kind === 'act') {
    if (ev.action === 'scroll') return 'act:scroll';
    const role = ev.anchor?.role ?? '';
    const label = normalizeText(ev.anchor?.label ?? '').slice(0, 48);
    const name = (ev.anchor?.name ?? '').toLowerCase();
    return `act:${ev.action}:${role}:${name || label}`;
  }
  return ev.kind;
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
  #passiveEvents = []; // Bounded ring of observed events
  #passiveHead = 0;
  #activeRecording = null; // { id, name, tabId, cookieStoreId, startedAt, events: [] }
  #nextRecordingIdx = 1;

  constructor(options = {}) {
    this.#maxPassiveEvents = clampFiniteInt(options.maxPassiveEvents, MAX_PASSIVE_EVENTS, 20, 2000, 'maxPassiveEvents');
  }

  get isRecording() {
    return Boolean(this.#activeRecording);
  }

  startRecording(options = {}) {
    const id = String(options.id ?? `rec-${this.#nextRecordingIdx++}`).replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 64);
    this.#activeRecording = {
      id,
      name: String(options.name ?? id).slice(0, 120),
      description: String(options.description ?? '').slice(0, 280),
      tabId: Number.isInteger(options.tabId) ? options.tabId : null,
      cookieStoreId: options.cookieStoreId ? String(options.cookieStoreId).slice(0, 64) : null,
      startedAt: new Date().toISOString(),
      events: [],
    };
    return {
      recording: true,
      id: this.#activeRecording.id,
      name: this.#activeRecording.name,
      tabId: this.#activeRecording.tabId,
    };
  }

  stopRecording() {
    if (!this.#activeRecording) {
      return { recording: false, compiled: null, stepCount: 0 };
    }
    const rec = this.#activeRecording;
    this.#activeRecording = null;
    if (rec.events.length === 0) {
      return { recording: false, compiled: null, stepCount: 0 };
    }
    const compiled = this.compileEvents(rec.events, {
      id: rec.id,
      name: rec.name,
      description: rec.description || `Recorded ${rec.events.length}-step workflow`,
      cookieStoreId: rec.cookieStoreId,
    });
    return { recording: false, compiled, stepCount: compiled.steps.length };
  }

  /**
   * Observe a completed browser action (from simulator OR live bridge).
   * Password values are NEVER stored — automatically converted to parameterized `secret` input.
   */
  observeEvent(raw) {
    if (!raw || !raw.kind) return;
    const isPassword = Boolean(raw.redacted || raw.node?.redacted || raw.node?.inputType === 'password');
    const anchor = raw.node ? createSemanticAnchor(raw.node, raw.snapshot ?? null) : (raw.anchor ?? null);

    const ev = {
      ts: Date.now(),
      tabId: Number.isInteger(raw.tabId) ? raw.tabId : null,
      cookieStoreId: raw.cookieStoreId ? String(raw.cookieStoreId).slice(0, 64) : 'firefox-default',
      url: raw.url ? String(raw.url).slice(0, 512) : '',
      urlPattern: raw.url ? generalizeUrlPattern(raw.url) : '',
      kind: String(raw.kind),
      ...(raw.action ? { action: String(raw.action) } : {}),
      ...(anchor ? { anchor } : {}),
      ...(raw.deltaY !== undefined ? { deltaY: raw.deltaY } : {}),
      ...(raw.key !== undefined ? { key: String(raw.key).slice(0, 32) } : {}),
      // SECURITY: scrub password input values immediately on ingestion!
      ...(!isPassword && raw.value !== undefined ? { value: String(raw.value).slice(0, 256) } : {}),
      ...(isPassword ? { redacted: true } : {}),
    };

    // Store in bounded passive trace ring
    this.#passiveEvents.push(ev);
    const activeLen = this.#passiveEvents.length - this.#passiveHead;
    if (activeLen > this.#maxPassiveEvents) {
      this.#passiveEvents[this.#passiveHead] = undefined;
      this.#passiveHead++;
      if (this.#passiveHead > 64 && this.#passiveHead * 2 >= this.#passiveEvents.length) {
        this.#passiveEvents = this.#passiveEvents.slice(this.#passiveHead);
        this.#passiveHead = 0;
      }
    }

    // Also append to active explicit recording if matching tab/container filter
    if (this.#activeRecording && this.#activeRecording.events.length < MAX_ACTIVE_RECORDING_STEPS) {
      const matchesTab = this.#activeRecording.tabId === null || ev.tabId === this.#activeRecording.tabId;
      const matchesStore = !this.#activeRecording.cookieStoreId || ev.cookieStoreId === this.#activeRecording.cookieStoreId;
      if (matchesTab && matchesStore) {
        this.#activeRecording.events.push(ev);
      }
    }
  }

  /**
   * Compile a sequence of observed events into a portable, parameterized routine definition.
   * When multiple occurrences (`variants`) are provided, any `fill`/`select` step whose value
   * varied across runs is automatically parameterized (`valueParam: "<name>"`).
   */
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
          steps.push({ id: `s${steps.length + 1}`, kind: 'act', action: 'scroll', deltaY: ev.deltaY ?? 480 });
        } else if (ev.anchor) {
          const step = {
            id: `s${steps.length + 1}`,
            kind: 'act',
            action: ev.action,
            anchor: structuredClone(ev.anchor),
          };
          if (ev.action === 'fill' || ev.action === 'select') {
            if (ev.redacted || ev.anchor.isPassword) {
              step.valueParam = 'secret';
            } else {
              // Check if values differed across repeated runs -> auto-parameterize!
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
            step.key = ev.key ?? 'Enter';
          }
          steps.push(step);
        }
      } else if (ev.kind === 'read') {
        steps.push({ id: `s${steps.length + 1}`, kind: 'read', maxChars: 12_000, outputKey: `read_${steps.length + 1}` });
      } else if (ev.kind === 'harExport') {
        steps.push({ id: `s${steps.length + 1}`, kind: 'harExport', scrubSecrets: true, outputKey: `har_${steps.length + 1}` });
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
   * Mine the passive trace buffer for recurring multi-step action patterns (length 2..8)
   * that occurred >= `minOccurrences` times on the same generalized URL pattern.
   * Returns ready-to-save compiled routine proposals with auto-parameterized inputs!
   */
  suggestRoutines(options = {}) {
    const minOccurrences = clampFiniteInt(options.minOccurrences, 2, 2, 20, 'minOccurrences');
    const minSteps = clampFiniteInt(options.minSteps, 2, 2, 8, 'minSteps');
    const maxSuggestions = clampFiniteInt(options.maxSuggestions, 5, 1, 20, 'maxSuggestions');
    const allowedContainerIds = Array.isArray(options.allowedContainerIds) ? new Set(options.allowedContainerIds) : null;

    const events = [];
    for (let i = this.#passiveHead; i < this.#passiveEvents.length; i++) {
      const ev = this.#passiveEvents[i];
      if (!ev) continue;
      if (allowedContainerIds && !allowedContainerIds.has(ev.cookieStoreId)) continue;
      events.push(ev);
    }

    // Group contiguous n-grams (preferring longer sequences first) by normalized action signature
    const candidates = new Map(); // sigKey -> { urlPattern, length, occurrences: [sliceEvents[]] }
    const maxLen = Math.min(8, Math.floor(events.length / minOccurrences));

    for (let len = maxLen; len >= minSteps; len--) {
      for (let start = 0; start <= events.length - len; start++) {
        const slice = events.slice(start, start + len);
        const urlPat = slice[0].urlPattern || '';
        const sig = `${urlPat}||${slice.map(signatureForEvent).join(' -> ')}`;
        let bucket = candidates.get(sig);
        if (!bucket) {
          bucket = { sig, urlPattern: urlPat, length: len, indices: [], occurrences: [] };
          candidates.set(sig, bucket);
        }
        // Only count non-overlapping occurrences!
        const lastStart = bucket.indices[bucket.indices.length - 1];
        if (lastStart === undefined || start >= lastStart + len) {
          bucket.indices.push(start);
          bucket.occurrences.push(slice);
        }
      }
    }

    const qualified = [...candidates.values()]
      .filter(b => b.occurrences.length >= minOccurrences)
      .sort((a, b) => (b.length * b.occurrences.length) - (a.length * a.occurrences.length));

    // Suppress sub-sequences already covered by a higher-ranked longer suggestion
    const chosenSigs = [];
    const suggestions = [];
    for (const item of qualified) {
      if (suggestions.length >= maxSuggestions) break;
      const stepSeq = item.sig.split('||')[1] ?? '';
      if (chosenSigs.some(prev => prev.includes(stepSeq))) continue;
      chosenSigs.push(stepSeq);

      const first = item.occurrences[0];
      const slugBase = (item.urlPattern.replace(/^https?:\/\//, '').replace(/[^a-zA-Z0-9]+/g, '-').slice(0, 28) || 'site').replace(/^-|-$/g, '');
      const proposed = this.compileEvents(first, {
        id: `auto-${slugBase}-${suggestions.length + 1}`,
        name: `Auto-detected ${item.length}-step workflow on ${item.urlPattern || 'page'}`,
        description: `Detected ${item.occurrences.length} repeated executions; inputs that varied across runs were auto-parameterized.`,
        urlPattern: item.urlPattern,
        cookieStoreId: first[0]?.cookieStoreId ?? null,
        variants: item.occurrences,
      });

      const parameterizedArgs = proposed.steps
        .map(s => s.valueParam)
        .filter(Boolean);

      suggestions.push({
        occurrences: item.occurrences.length,
        stepCount: item.length,
        urlPattern: item.urlPattern,
        estimatedTokensSavedPerRun: item.length * 420,
        parameterizedArgs,
        proposedRoutine: proposed,
      });
    }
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
