/**
 * Fast, deterministic heuristic token estimator (BPE-like approximation) for measuring
 * agent context savings across Raw HTML vs Readability Markdown vs Compact @eN ARIA vs Diff.
 * Reports both clamped reductionPercent and signed tokenDelta (negative = savings, positive = expansion).
 */

export function estimateTokens(text) {
  if (!text) return 0;
  const s = String(text);
  let tokens = 0;
  let i = 0;
  const len = s.length;
  while (i < len) {
    const ch = s.charCodeAt(i);
    if (ch <= 32) {
      while (i < len && s.charCodeAt(i) <= 32) i++;
      continue;
    }
    if ((ch >= 48 && ch <= 57) || (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch === 95) {
      const start = i;
      while (i < len) {
        const c = s.charCodeAt(i);
        if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95) i++;
        else break;
      }
      const wordLen = i - start;
      tokens += wordLen <= 6 ? 1 : Math.ceil(wordLen / 4);
      continue;
    }
    const start = i;
    while (i < len) {
      const c = s.charCodeAt(i);
      if (c > 32 && !((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95)) i++;
      else break;
    }
    tokens += Math.ceil((i - start) / 2);
  }
  return tokens;
}

export function computeSavingsReport(rawHtml, compactText) {
  const rawChars = rawHtml.length;
  const compactChars = compactText.length;
  const rawTokens = estimateTokens(rawHtml);
  const compactTokens = estimateTokens(compactText);
  const tokenDelta = compactTokens - rawTokens; // negative = saved, positive = expanded
  const savedTokens = Math.max(0, rawTokens - compactTokens);
  const reductionPercent = rawTokens > 0 ? Number(((savedTokens / rawTokens) * 100).toFixed(2)) : 0;
  return {
    estimator: 'heuristic-bpe-approx',
    rawChars,
    compactChars,
    rawTokens,
    compactTokens,
    tokenDelta,
    savedTokens,
    reductionPercent,
  };
}
