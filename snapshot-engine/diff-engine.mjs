/**
 * Turn-to-turn incremental snapshot diff engine.
 * Compares previous and current compact ARIA snapshots and emits ONLY
 * added, changed, and removed nodes — saving another 60-90% tokens across multi-step loops.
 */

import { estimateTokens } from './tokenizer.mjs';

function nodeFingerprint(node) {
  return JSON.stringify([
    node.role,
    node.label,
    node.value ?? '',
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
  if (n.value) flags.push(`val="${n.value}"`);
  if (n.href) flags.push(`href="${n.href}"`);
  return `${n.ref} ${n.role} "${n.label}"${flags.length ? ` [${flags.join(', ')}]` : ''}`;
}

export function diffAriaSnapshots(prevSnapshot, nextSnapshot) {
  if (!prevSnapshot) {
    return {
      mode: 'diff',
      fullReset: true,
      fromVersion: null,
      toVersion: nextSnapshot.snapshotVersion,
      added: nextSnapshot.nodes,
      changed: [],
      removed: [],
      text: nextSnapshot.text,
      tokenSavingsVsFull: {
        fullTokens: estimateTokens(nextSnapshot.text),
        diffTokens: estimateTokens(nextSnapshot.text),
        reductionPercent: 0,
      },
    };
  }

  const prevByRef = new Map(prevSnapshot.nodes.map(n => [n.ref, n]));
  const nextByRef = new Map(nextSnapshot.nodes.map(n => [n.ref, n]));

  const added = [];
  const changed = [];
  const removed = [];

  for (const [ref, nextNode] of nextByRef) {
    const prevNode = prevByRef.get(ref);
    if (!prevNode) {
      added.push(nextNode);
    } else if (nodeFingerprint(prevNode) !== nodeFingerprint(nextNode)) {
      changed.push({ before: prevNode, after: nextNode });
    }
  }
  for (const [ref, prevNode] of prevByRef) {
    if (!nextByRef.has(ref)) {
      removed.push(prevNode);
    }
  }

  const lines = [
    `diff v${prevSnapshot.snapshotVersion} -> v${nextSnapshot.snapshotVersion} (${nextSnapshot.url || 'local'})`,
  ];
  if (prevSnapshot.title !== nextSnapshot.title) {
    lines.push(`~ title: "${nextSnapshot.title}"`);
  }
  if (prevSnapshot.blockingModal !== nextSnapshot.blockingModal) {
    lines.push(`~ modal: ${nextSnapshot.blockingModal ?? 'none'}`);
  }
  if (added.length === 0 && changed.length === 0 && removed.length === 0 && prevSnapshot.url === nextSnapshot.url && prevSnapshot.title === nextSnapshot.title) {
    lines.push('= no interactive changes');
  } else {
    for (const n of added) lines.push(`+ ${formatNodeCompact(n)}`);
    for (const c of changed) lines.push(`~ ${formatNodeCompact(c.after)}`);
    for (const n of removed) lines.push(`- ${n.ref} ${n.role} "${n.label}"`);
  }

  const text = lines.join('\n');
  const fullTokens = estimateTokens(nextSnapshot.text);
  const diffTokens = estimateTokens(text);
  const reductionPercent = fullTokens > 0
    ? Number((Math.max(0, fullTokens - diffTokens) / fullTokens * 100).toFixed(2))
    : 0;

  return {
    mode: 'diff',
    fullReset: false,
    fromVersion: prevSnapshot.snapshotVersion,
    toVersion: nextSnapshot.snapshotVersion,
    added,
    changed,
    removed,
    text,
    tokenSavingsVsFull: {
      fullTokens,
      diffTokens,
      reductionPercent,
    },
  };
}
