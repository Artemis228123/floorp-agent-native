/**
 * Turn-to-turn incremental snapshot diff engine.
 *  - Triggers fullReset on URL origin/path changes
 *  - Explicitly tracks humanGate appearance and clearance transitions
 *  - Matches nodes by stable semantic key (role + label + name + href) before positional ref
 *    so inserting a banner at the top of the DOM emits a compact addition + reindex notice
 *    instead of reporting 100% of nodes as changed!
 */

import { estimateTokens } from './tokenizer.mjs';

function stableKey(node) {
  return `${node.role}|${node.label}|${node.name ?? ''}|${node.href ?? ''}`;
}

function stateFingerprint(node) {
  return JSON.stringify([
    node.role,
    node.label,
    node.redacted ? '[redacted]' : (node.value ?? ''),
    node.href ?? '',
    Boolean(node.disabled),
    Boolean(node.hidden),
    Boolean(node.checked),
    node.obscuredBy ?? '',
  ]);
}

function formatNodeCompact(n) {
  const flags = [];
  if (n.disabled) flags.push('disabled');
  if (n.hidden) flags.push('hidden');
  if (n.obscuredBy) flags.push(`obscured:${n.obscuredBy}`);
  if (n.checked) flags.push('checked');
  if (n.redacted) flags.push('password:redacted');
  else if (n.value) flags.push(`val="${n.value}"`);
  if (n.href) flags.push(`href="${n.href}"`);
  return `${n.ref} ${n.role} "${n.label}"${flags.length ? ` [${flags.join(', ')}]` : ''}`;
}

function urlOriginPath(rawUrl) {
  if (!rawUrl) return '';
  try {
    const u = new URL(rawUrl);
    return `${u.origin}${u.pathname}`;
  } catch {
    return rawUrl;
  }
}

export function diffAriaSnapshots(prevSnapshot, nextSnapshot) {
  const navReset = Boolean(
    prevSnapshot
    && prevSnapshot.url
    && nextSnapshot.url
    && urlOriginPath(prevSnapshot.url) !== urlOriginPath(nextSnapshot.url),
  );

  if (!prevSnapshot || navReset) {
    const fullTokens = estimateTokens(nextSnapshot.text);
    const prevGate = Boolean(prevSnapshot?.humanGate?.detected);
    const nextGate = Boolean(nextSnapshot.humanGate?.detected);
    const humanGateChanged = prevSnapshot ? prevGate !== nextGate : nextGate;
    return {
      mode: 'diff',
      fullReset: true,
      resetReason: navReset ? 'url_changed' : 'initial_snapshot',
      fromVersion: prevSnapshot?.snapshotVersion ?? null,
      toVersion: nextSnapshot.snapshotVersion,
      humanGateChanged,
      humanGate: nextSnapshot.humanGate ?? { detected: false, reason: null },
      added: nextSnapshot.nodes,
      changed: [],
      removed: [],
      reindexed: [],
      text: nextSnapshot.text,
      tokenSavingsVsFull: {
        fullTokens,
        diffTokens: fullTokens,
        tokenDelta: 0,
        reductionPercent: 0,
      },
    };
  }

  // Group previous nodes by stable semantic key (FIFO queue per key for duplicates)
  const prevQueues = new Map();
  for (const n of prevSnapshot.nodes) {
    const k = stableKey(n);
    const q = prevQueues.get(k);
    if (q) q.push(n);
    else prevQueues.set(k, [n]);
  }

  const added = [];
  const changed = [];
  const reindexed = [];
  const unmatchedNext = [];

  // Pass 1: match by stable semantic key
  for (const nextNode of nextSnapshot.nodes) {
    const k = stableKey(nextNode);
    const q = prevQueues.get(k);
    if (q && q.length > 0) {
      const prevNode = q.shift();
      if (stateFingerprint(prevNode) !== stateFingerprint(nextNode)) {
        changed.push({ before: prevNode, after: nextNode });
      } else if (prevNode.ref !== nextNode.ref) {
        reindexed.push({ from: prevNode.ref, to: nextNode.ref, label: nextNode.label });
      }
    } else {
      unmatchedNext.push(nextNode);
    }
  }

  // Pass 2: match remaining nodes by exact same ref (e.g., button label mutated in-place)
  const leftoverPrevByRef = new Map();
  for (const q of prevQueues.values()) {
    for (const prevNode of q) {
      leftoverPrevByRef.set(prevNode.ref, prevNode);
    }
  }
  for (const nextNode of unmatchedNext) {
    const sameRefPrev = leftoverPrevByRef.get(nextNode.ref);
    if (sameRefPrev && sameRefPrev.role === nextNode.role) {
      leftoverPrevByRef.delete(nextNode.ref);
      changed.push({ before: sameRefPrev, after: nextNode });
    } else {
      added.push(nextNode);
    }
  }
  const removed = [...leftoverPrevByRef.values()];

  const prevGate = Boolean(prevSnapshot.humanGate?.detected);
  const nextGate = Boolean(nextSnapshot.humanGate?.detected);
  const humanGateChanged = prevGate !== nextGate;

  const lines = [
    `diff v${prevSnapshot.snapshotVersion} -> v${nextSnapshot.snapshotVersion} (${nextSnapshot.url || 'local'})`,
  ];
  if (prevSnapshot.title !== nextSnapshot.title) {
    lines.push(`~ title: "${nextSnapshot.title}"`);
  }
  if (humanGateChanged) {
    lines.push(nextGate ? '+ ! human_gate_detected: handoff required' : '- ! human_gate_cleared');
  }
  if (prevSnapshot.blockingModal !== nextSnapshot.blockingModal) {
    lines.push(`~ modal: ${nextSnapshot.blockingModal ?? 'none'}`);
  }

  const hasChanges =
    added.length > 0
    || changed.length > 0
    || removed.length > 0
    || reindexed.length > 0
    || humanGateChanged
    || prevSnapshot.title !== nextSnapshot.title
    || prevSnapshot.blockingModal !== nextSnapshot.blockingModal;

  if (!hasChanges) {
    lines.push('= no interactive changes');
  } else {
    for (const n of added) lines.push(`+ ${formatNodeCompact(n)}`);
    for (const c of changed) lines.push(`~ ${formatNodeCompact(c.after)}`);
    for (const n of removed) lines.push(`- ${n.ref} ${n.role} "${n.label}"`);
    if (reindexed.length > 0) {
      lines.push(`# reindexed: ${reindexed.map(r => `${r.from}->${r.to}`).join(', ')}`);
    }
  }

  const text = lines.join('\n');
  const fullTokens = estimateTokens(nextSnapshot.text);
  const diffTokens = estimateTokens(text);
  const tokenDelta = diffTokens - fullTokens;
  const reductionPercent = fullTokens > 0
    ? Number((Math.max(0, fullTokens - diffTokens) / fullTokens * 100).toFixed(2))
    : 0;

  return {
    mode: 'diff',
    fullReset: false,
    resetReason: null,
    fromVersion: prevSnapshot.snapshotVersion,
    toVersion: nextSnapshot.snapshotVersion,
    humanGateChanged,
    humanGate: nextSnapshot.humanGate ?? { detected: false, reason: null },
    added,
    changed,
    removed,
    reindexed,
    text,
    tokenSavingsVsFull: {
      fullTokens,
      diffTokens,
      tokenDelta,
      reductionPercent,
    },
  };
}
