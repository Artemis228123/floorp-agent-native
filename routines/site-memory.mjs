/**
 * Bounded Per-Origin Site Memory (LRU).
 * Remembers structural knowledge across visits so agents don't start cold every session:
 *  - Preferred token-compact view mode per origin (`read` / `act` / `diff`)
 *  - Known human-gate URL paths (so agents expect handoff immediately instead of wasting steps)
 *  - Verified high-reliability semantic anchors seen on that origin
 *  - Strict LRU bounds: max 64 origins, 20 gates/origin, 40 anchors/origin (zero leaks!)
 */

import { clampFiniteInt } from '../protocol/schema.mjs';
import { extractOrigin, generalizeUrlPattern } from './anchor.mjs';

export class BoundedSiteMemory {
  #maxOrigins;
  #maxGatesPerOrigin;
  #maxAnchorsPerOrigin;
  #origins = new Map(); // origin -> record (LRU order via Map insertion)

  constructor(options = {}) {
    this.#maxOrigins = clampFiniteInt(options.maxOrigins, 64, 4, 256, 'maxOrigins');
    this.#maxGatesPerOrigin = clampFiniteInt(options.maxGatesPerOrigin, 20, 2, 100, 'maxGatesPerOrigin');
    this.#maxAnchorsPerOrigin = clampFiniteInt(options.maxAnchorsPerOrigin, 40, 4, 200, 'maxAnchorsPerOrigin');
  }

  #touchOrigin(rawUrl) {
    const origin = extractOrigin(rawUrl);
    if (!origin) return null;
    let rec = this.#origins.get(origin);
    if (rec) {
      this.#origins.delete(origin);
      this.#origins.set(origin, rec);
      return rec;
    }
    if (this.#origins.size >= this.#maxOrigins) {
      const oldest = this.#origins.keys().next().value;
      if (oldest) this.#origins.delete(oldest);
    }
    rec = {
      origin,
      visits: 0,
      lastSeenAt: new Date().toISOString(),
      preferredViewMode: 'read',
      knownGatePatterns: [],
      anchors: new Map(), // key -> { role, label, name, hits }
      routineIds: new Set(),
    };
    this.#origins.set(origin, rec);
    return rec;
  }

  observePage({ url, viewMode, humanGate, snapshot }) {
    const rec = this.#touchOrigin(url);
    if (!rec) return;
    rec.visits++;
    rec.lastSeenAt = new Date().toISOString();
    if (viewMode === 'read' || viewMode === 'act' || viewMode === 'diff') {
      rec.preferredViewMode = viewMode;
    }
    if (humanGate?.detected) {
      const pat = generalizeUrlPattern(url);
      if (pat && !rec.knownGatePatterns.includes(pat)) {
        rec.knownGatePatterns.push(pat);
        if (rec.knownGatePatterns.length > this.#maxGatesPerOrigin) {
          rec.knownGatePatterns.shift();
        }
      }
    }
    if (Array.isArray(snapshot?.nodes)) {
      for (const node of snapshot.nodes.slice(0, 25)) {
        if (!node?.label || !node?.role || node.redacted) continue;
        const key = `${node.role}|${node.name || node.label.toLowerCase().slice(0, 48)}`;
        const prev = rec.anchors.get(key);
        if (prev) {
          prev.hits++;
          prev.label = node.label.slice(0, 120);
        } else {
          if (rec.anchors.size >= this.#maxAnchorsPerOrigin) {
            const oldestKey = rec.anchors.keys().next().value;
            if (oldestKey) rec.anchors.delete(oldestKey);
          }
          rec.anchors.set(key, {
            role: node.role,
            label: node.label.slice(0, 120),
            name: node.name ?? '',
            hits: 1,
          });
        }
      }
    }
  }

  linkRoutine(urlPattern, routineId) {
    const rec = this.#touchOrigin(urlPattern);
    if (!rec || !routineId) return;
    rec.routineIds.add(String(routineId));
  }

  query(originFilter = null) {
    const list = [];
    for (const rec of this.#origins.values()) {
      if (originFilter && rec.origin !== originFilter && !rec.origin.includes(originFilter)) continue;
      list.push({
        origin: rec.origin,
        visits: rec.visits,
        lastSeenAt: rec.lastSeenAt,
        preferredViewMode: rec.preferredViewMode,
        knownGatePatterns: [...rec.knownGatePatterns],
        linkedRoutines: [...rec.routineIds],
        topAnchors: [...rec.anchors.values()]
          .sort((a, b) => b.hits - a.hits)
          .slice(0, 10),
      });
    }
    return list;
  }

  stats() {
    return {
      trackedOrigins: this.#origins.size,
      maxOrigins: this.#maxOrigins,
    };
  }
}
