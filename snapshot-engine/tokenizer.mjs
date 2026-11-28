/**
 * Fast, deterministic token estimator for measuring agent context savings
 * across Raw HTML vs Readability Markdown vs Compact @eN ARIA vs Incremental Diff.
 * Uses a conservative BPE-like heuristic (~3.7 chars per token for prose, ~2.8 for markup/punctuation).
 */

export function estimateTokens(text) {
  if (!text) return 0;
  const s = String(text);
  let tokens = 0;
  let i = 0;
  const len = s.length;
  while (i < len) {
    const ch = s.charCodeAt(i);
    // Whitespace run
    if (ch <= 32) {
      while (i < len && s.charCodeAt(i) <= 32) i++;
      continue;
    }
    // Word / alphanumeric identifier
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
    // Punctuation / angle brackets / symbols (expensive in HTML!)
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
  const savedTokens = Math.max(0, rawTokens - compactTokens);
  const reductionPercent = rawTokens > 0 ? Number(((savedTokens / rawTokens) * 100).toFixed(2)) : 0;
  return {
    rawChars,
    compactChars,
    rawTokens,
    compactTokens,
    savedTokens,
    reductionPercent,
  };
}
