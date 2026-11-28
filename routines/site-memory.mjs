/**
 * Bounded Per-Origin Site Memory (LRU).
 * Remembers structural knowledge across visits without unbounded growth:
 *  - Preferred token-compact view mode per origin (`read` / `act` / `diff`)
 *  - Known human-gate URL paths (so agents expect handoff immediately)
 *  - Verified high-reliability semantic anchors seen on that origin
 *  - Strict LRU bounds: max 64 origins, 20 gates/origin, 40 anchors/origin
 *  - Linked routine IDs are derived live from the bounded routine store at query time
 *    (zero stale links on delete/evict/replace and automatic container-scope filtering!)
 */

import { clampFiniteInt } from '../protocol/schema.mjs';
import { extractOrigin, generalizeUrlPattern } from './anchor.mjs';

export class BoundedSiteMemory {
  #maxOrigins;
  #maxGatesPerOrigin;
  #maxAnchorsPerOrigin;
  #origins = new Map(); // `${cookieStoreId}::${origin}` -> record (LRU order)

  constructor(options = {}) {
    this.#maxOrigins = clampFiniteInt(options.maxOrigins, 64, 4, 256, 'maxOrigins');
    this.#maxGatesPerOrigin = clampFiniteInt(options.maxGatesPerOrigin, 20, 2, 100, 'maxGatesPerOrigin');
    this.#maxAnchorsPerOrigin = clampFiniteInt(options.maxAnchorsPerOrigin, 40, 4, 200, 'maxAnchorsPerOrigin');
  }

  #touchOrigin(rawUrl, cookieStoreId = 'firefox-default') {
    const origin = extractOrigin(rawUrl);
    if (!origin) return null;
    const storeId = cookieStoreId ? String(cookieStoreId).slice(0, 64) : 'firefox-default';
    const key = `${storeId}::${origin}`;
    let rec = this.#origins.get(key);
    if (rec) {
      this.#origins.delete(key);
      this.#origins.set(key, rec);
      return rec;
    }
    if (this.#origins.size >= this.#maxOrigins) {
      const oldest = this.#origins.keys().next().value;
      if (oldest) this.#origins.delete(oldest);
    }
    rec = {
      origin,
      cookieStoreId: storeId,
      visits: 0,
      lastSeenAt: new Date().toISOString(),
      preferredViewMode: 'read',
      knownGatePatterns: [],
      anchors: new Map(), // key -> { role, label, name, hits }
    };
    this.#origins.set(key, rec);
    return rec;
  }

  observePage({ url, cookieStoreId = 'firefox-default', viewMode, humanGate, snapshot }) {
    const rec = this.#touchOrigin(url, cookieStoreId);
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

  query(originFilter = null, activeRoutines = [], allowedContainers = null) {
    const allowedSet = Array.isArray(allowedContainers) ? new Set(allowedContainers) : null;
    // Derive linked routines directly from the bounded store so delete/evict never leave stale IDs
    const routinesByKey = new Map();
    const unscopedByOrigin = new Map();
    for (const r of activeRoutines) {
      const o = extractOrigin(r.urlPattern);
      if (!o) continue;
      if (r.cookieStoreId) {
        const k = `${r.cookieStoreId}::${o}`;
        let list = routinesByKey.get(k);
        if (!list) {
          list = [];
          routinesByKey.set(k, list);
        }
        list.push(r.id);
      } else if (!allowedSet) {
        let list = unscopedByOrigin.get(o);
        if (!list) {
          list = [];
          unscopedByOrigin.set(o, list);
        }
        list.push(r.id);
      }
    }

    const out = [];
    for (const rec of this.#origins.values()) {
      if (allowedSet && !allowedSet.has(rec.cookieStoreId)) continue;
      if (originFilter && rec.origin !== originFilter && !rec.origin.includes(originFilter)) continue;
      const scopedLinked = routinesByKey.get(`${rec.cookieStoreId}::${rec.origin}`) ?? [];
      const globalLinked = !allowedSet ? (unscopedByOrigin.get(rec.origin) ?? []) : [];
      out.push({
        origin: rec.origin,
        cookieStoreId: rec.cookieStoreId,
        visits: rec.visits,
        lastSeenAt: rec.lastSeenAt,
        preferredViewMode: rec.preferredViewMode,
        knownGatePatterns: [...rec.knownGatePatterns],
        linkedRoutines: [...scopedLinked, ...globalLinked],
        topAnchors: [...rec.anchors.values()]
          .sort((a, b) => b.hits - a.hits)
          .slice(0, 10),
      });
    }
    return out;
  }

  stats() {
    return {
      trackedOrigins: this.#origins.size,
      maxOrigins: this.#maxOrigins,
    };
  }
}
