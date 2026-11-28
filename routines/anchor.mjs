/**
 * Semantic Target Anchoring, ReDoS-Free URL Matching, & Deterministic Self-Healing Scorer.
 *
 * Why traditional recordings break: they rely on brittle CSS/XPath or positional @eN refs.
 * This module fingerprints each interacted control using multi-signal ARIA semantics
 * (role, normalized label tokens, name attribute, href pathname, inputType, heading context,
 * and neighboring control labels) and scores candidate nodes on mutated pages with:
 *  - Hard role-family compatibility (never heals a textbox onto a button)
 *  - Strict confidence threshold (default >= 0.68)
 *  - Strict ambiguity margin guard (default >= 0.12 gap between #1 and #2 candidate)
 *  - Destructive-action guard (refuses silent heuristic healing onto destructive buttons)
 *  - Zero regex compilation on untrusted user strings (ReDoS-proof glob/path matching)
 */

const ROLE_FAMILIES = Object.freeze(Object.assign(Object.create(null), {
  button: 'trigger',
  link: 'navigation',
  menuitem: 'trigger',
  tab: 'trigger',
  textbox: 'text_input',
  searchbox: 'text_input',
  spinbutton: 'text_input',
  combobox: 'select',
  listbox: 'select',
  option: 'select',
  checkbox: 'toggle',
  switch: 'toggle',
  radio: 'toggle',
  slider: 'range',
}));

export const DESTRUCTIVE_LABEL_RE = /\b(delete|remove|purge|destroy|drop|wipe|revoke|terminate|cancel\s+subscription|transfer|wire|pay|charge|purchase|checkout|place\s+order|submit\s+order|confirm\s+payment|force\s+rollback|reset\s+all)\b/i;

export function normalizeText(value) {
  return String(value ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9\s/_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function tokenizeLabel(value) {
  const norm = normalizeText(value);
  if (!norm) return [];
  const raw = norm.split(/\s+/).filter(Boolean);
  const out = [];
  const seen = new Set();
  for (const tok of raw) {
    if (tok.length > 0 && !seen.has(tok) && out.length < 24) {
      seen.add(tok);
      out.push(tok);
    }
  }
  return out;
}

export function extractHrefPath(rawHref) {
  if (!rawHref) return '';
  const str = String(rawHref).trim();
  try {
    const u = new URL(str, 'https://placeholder.local');
    return `${u.pathname}`.replace(/\/+$/, '') || '/';
  } catch {
    return str.split(/[?#]/)[0].slice(0, 160);
  }
}

export function extractOriginPath(rawUrl) {
  if (!rawUrl) return '';
  try {
    const u = new URL(String(rawUrl));
    const p = u.pathname.replace(/\/+$/, '') || '/';
    return `${u.origin}${p}`;
  } catch {
    return String(rawUrl).split(/[?#]/)[0].slice(0, 200);
  }
}

const SCHEME_PREFIX_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;
const AUTHORITY_PREFIX_RE = /^(?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\//;

export function extractOrigin(rawUrl) {
  if (!rawUrl) return '';
  const str = String(rawUrl).trim();
  const schemeMatch = SCHEME_PREFIX_RE.exec(str);
  if (schemeMatch) {
    const rest = str.slice(schemeMatch[0].length);
    const slashIdx = rest.search(/[\\/?#]/);
    const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    if (authority.includes('*')) return '';
  }
  try {
    const u = new URL(str);
    if (!u.origin || u.origin === 'null' || u.hostname.includes('*')) return '';
    return u.origin;
  } catch {
    return '';
  }
}

const SENSITIVE_PARAM_TOKENS = new Set([
  'token', 'secret', 'password', 'passwd', 'pwd', 'key', 'apikey', 'auth', 'authorization',
  'session', 'sid', 'cookie', 'jwt', 'bearer', 'code', 'sig', 'signature', 'credential',
  'cred', 'nonce', 'otp', 'pin', 'csrf', 'xsrf',
]);

function isSensitiveParamName(paramName) {
  const normalized = String(paramName ?? '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
  if (!normalized) return false;
  const compact = normalized.replace(/\s+/g, '');
  if (SENSITIVE_PARAM_TOKENS.has(compact)) return true;
  for (const tok of normalized.split(/\s+/)) {
    if (SENSITIVE_PARAM_TOKENS.has(tok)) return true;
  }
  return false;
}

/**
 * Shared URL sanitizer for persisted navigation steps and error diagnostics:
 *  - Strips userinfo (`user:pass@`) and URL fragments (`#access_token=...`) unconditionally
 *  - When `stripAllQuery` is true (for diagnostics), strips the entire query string
 *  - Otherwise removes sensitive credential/session query parameters (including camelCase/snake_case)
 */
export function sanitizeUrlForStorage(rawUrl, options = {}) {
  if (!rawUrl) return '';
  const str = String(rawUrl).trim();
  const stripAllQuery = options.stripAllQuery === true;
  try {
    const u = new URL(str);
    u.username = '';
    u.password = '';
    u.hash = '';
    if (stripAllQuery) {
      u.search = '';
    } else {
      for (const k of [...u.searchParams.keys()]) {
        if (isSensitiveParamName(k)) u.searchParams.delete(k);
      }
    }
    return u.toString().slice(0, 512);
  } catch {
    // Strip authority userinfo (including network-path `//` and oversized userinfo), query, and fragment BEFORE slicing
    return sanitizeUrlPattern(str).slice(0, 512);
  }
}

export function sanitizeUrlForDiagnostics(rawUrl) {
  return sanitizeUrlForStorage(rawUrl, { stripAllQuery: true });
}

/**
 * Normalize a routine/step `urlPattern` before storing or logging it:
 *  - Preserves `*` wildcards in the pathname (e.g., `https://ops.example.test/orders/*`)
 *  - Handles both `scheme://` AND network-path `//` authorities and strips userinfo BEFORE any length slicing
 *  - Strips query strings (`?token=...`) and fragments (`#access_token=...`) since `matchUrlPattern` matches `origin + pathname` only.
 */
export function sanitizeUrlPattern(rawPattern) {
  const str = String(rawPattern ?? '').trim();
  if (!str) return '';
  const noFragOrQuery = str.split(/[?#]/)[0];
  const authMatch = AUTHORITY_PREFIX_RE.exec(noFragOrQuery);
  if (authMatch) {
    const prefix = authMatch[0];
    const rest = noFragOrQuery.slice(prefix.length);
    const slashIdx = rest.search(/[\\/]/);
    const rawAuth = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const pathPart = slashIdx === -1 ? '' : rest.slice(slashIdx);
    const cleanAuth = rawAuth.includes('@') ? rawAuth.slice(rawAuth.lastIndexOf('@') + 1) : rawAuth;
    return `${prefix}${cleanAuth}${pathPart}`.slice(0, 256);
  }
  return noFragOrQuery.slice(0, 256);
}

function normalizeUrlPattern(pattern) {
  const raw = String(pattern ?? '').trim();
  if (!raw) return '';
  const schemeMatch = SCHEME_PREFIX_RE.exec(raw);
  if (schemeMatch) {
    const prefixLen = schemeMatch[0].length;
    const slashAfterOrigin = raw.indexOf('/', prefixLen);
    if (slashAfterOrigin === -1) return `${raw}/`;
    const originPart = raw.slice(0, slashAfterOrigin);
    const rawPath = raw.slice(slashAfterOrigin).split(/[?#]/)[0];
    const normPath = rawPath.replace(/\/+$/, '') || '/';
    return `${originPart}${normPath}`;
  }
  return raw.split(/[?#]/)[0].replace(/\/+$/, '') || '/';
}

/**
 * Parameterize dynamic path segments (numeric IDs, UUIDs, hex SHAs) into `*` wildcards
 * so recurring runs on `/orders/9041` and `/orders/9042` share one stable URL pattern.
 */
export function generalizeUrlPattern(rawUrl) {
  if (!rawUrl) return '';
  try {
    const u = new URL(String(rawUrl));
    const segs = u.pathname.split('/').map((seg) => {
      if (!seg) return '';
      if (/^\d+$/.test(seg)) return '*';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return '*';
      if (/^[0-9a-f]{16,}$/i.test(seg)) return '*';
      return seg;
    });
    const normPath = segs.join('/').replace(/\/+$/, '') || '/';
    return `${u.origin}${normPath}`;
  } catch {
    return String(rawUrl).split(/[?#]/)[0].slice(0, 200);
  }
}

/**
 * ReDoS-safe wildcard matcher (`*` matches any non-empty or empty run, capped at 16 wildcards).
 * Normalizes root paths identically on both operands so `https://example.com/` matches itself!
 * Never constructs a dynamic RegExp from untrusted strings.
 */
export function matchUrlPattern(pattern, rawUrl) {
  if (!pattern || !rawUrl) return false;
  const target = extractOriginPath(rawUrl);
  const pat = normalizeUrlPattern(pattern);
  if (!pat || !target) return false;
  if (pat === target) return true;
  const parts = pat.split('*');
  if (parts.length === 1) return pat === target;
  if (parts.length > 17) return false;

  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (i === 0) {
      if (!target.startsWith(part)) return false;
      pos = part.length;
    } else if (i === parts.length - 1) {
      if (!target.endsWith(part)) return false;
      if (target.length - part.length < pos) return false;
    } else if (part.length > 0) {
      const found = target.indexOf(part, pos);
      if (found === -1) return false;
      pos = found + part.length;
    }
  }
  return true;
}

export function isDestructiveLabel(label) {
  return DESTRUCTIVE_LABEL_RE.test(String(label ?? ''));
}

/**
 * Build a portable multi-signal semantic anchor from a snapshot node + surrounding snapshot context.
 */
export function createSemanticAnchor(node, snapshot = null) {
  const nodes = Array.isArray(snapshot?.nodes) ? snapshot.nodes : [];
  const idx = nodes.findIndex(n => n.ref === node.ref);
  const neighbors = [];
  if (idx >= 0) {
    for (const offset of [-2, -1, 1, 2]) {
      const nb = nodes[idx + offset];
      if (nb?.label) {
        const clean = normalizeText(nb.label).slice(0, 48);
        if (clean && !neighbors.includes(clean)) neighbors.push(clean);
      }
    }
  }
  const headings = Array.isArray(snapshot?.headings)
    ? snapshot.headings.slice(0, 3).map(h => normalizeText(h.text).slice(0, 64)).filter(Boolean)
    : [];

  return {
    role: String(node.role ?? '').toLowerCase(),
    tag: String(node.tag ?? '').toLowerCase(),
    label: String(node.label ?? '').slice(0, 120),
    labelTokens: tokenizeLabel(node.label),
    name: node.name ? String(node.name).slice(0, 80) : '',
    hrefPath: node.href ? extractHrefPath(node.href) : '',
    inputType: node.inputType ? String(node.inputType).toLowerCase() : '',
    headings,
    neighbors,
    destructive: isDestructiveLabel(node.label),
    isPassword: Boolean(node.redacted || node.inputType === 'password'),
  };
}

const UI_VERB_SYNONYMS = Object.freeze(Object.assign(Object.create(null), {
  retry: 'replay',
  rerun: 'replay',
  reprocess: 'replay',
  filter: 'search',
  find: 'search',
  lookup: 'search',
  signin: 'login',
  authenticate: 'login',
  proceed: 'continue',
  next: 'continue',
  apply: 'save',
  confirm: 'submit',
  close: 'dismiss',
  hide: 'dismiss',
}));

function canonicalizeToken(tok) {
  return UI_VERB_SYNONYMS[tok] ?? tok;
}

function tokenSimilarity(aList, bList) {
  if (aList.length === 0 || bList.length === 0) return 0;
  const setA = new Set(aList.map(canonicalizeToken));
  const setB = new Set(bList.map(canonicalizeToken));
  let inter = 0;
  for (const x of setA) {
    if (setB.has(x)) inter++;
  }
  if (inter === 0) return 0;
  const union = setA.size + setB.size - inter;
  const jaccard = union > 0 ? inter / union : 0;
  // Blend Jaccard with Dice/Overlap so adding clarifying words ("Replay selected" -> "Retry selected webhooks")
  // retains strong confidence without collapsing precision on unrelated buttons
  const dice = (2 * inter) / (setA.size + setB.size);
  return Number((0.45 * jaccard + 0.55 * dice).toFixed(4));
}

function jaccardSimilarity(aList, bList) {
  if (aList.length === 0 || bList.length === 0) return 0;
  const setA = new Set(aList);
  const setB = new Set(bList);
  let inter = 0;
  for (const x of setA) {
    if (setB.has(x)) inter++;
  }
  const union = setA.size + setB.size - inter;
  return union > 0 ? inter / union : 0;
}

function rolesCompatible(anchorRole, candidateRole) {
  if (!anchorRole || !candidateRole) return { compatible: false, exact: false };
  if (anchorRole === candidateRole) return { compatible: true, exact: true };
  const famA = ROLE_FAMILIES[anchorRole] ?? anchorRole;
  const famB = ROLE_FAMILIES[candidateRole] ?? candidateRole;
  if (famA === famB) return { compatible: true, exact: false };
  return { compatible: false, exact: false };
}

function scoreCandidate(anchor, candidate, snapshot) {
  const roleCheck = rolesCompatible(anchor.role, candidate.role);
  if (!roleCheck.compatible) return null;

  // Never heal across password <-> non-password boundary
  const candPassword = Boolean(candidate.redacted || candidate.inputType === 'password');
  if (Boolean(anchor.isPassword) !== candPassword) return null;

  const reasons = [];
  let weightTotal = 0;
  let score = 0;

  // 1. Role signal (0.30)
  weightTotal += 0.30;
  if (roleCheck.exact) {
    score += 0.30;
    reasons.push(`role:${candidate.role}`);
  } else {
    score += 0.22;
    reasons.push(`role-family:${candidate.role}`);
  }

  // 2. Stable HTML name attribute (0.28 when anchor has name)
  if (anchor.name) {
    weightTotal += 0.28;
    if (candidate.name && candidate.name.toLowerCase() === anchor.name.toLowerCase()) {
      score += 0.28;
      reasons.push(`name:${candidate.name}`);
    }
  }

  // 3. Label similarity: exact / substring / token Jaccard (0.32 when anchor has label)
  const normAnchorLabel = normalizeText(anchor.label);
  const normCandLabel = normalizeText(candidate.label);
  if (normAnchorLabel) {
    weightTotal += 0.32;
    if (normAnchorLabel === normCandLabel) {
      score += 0.32;
      reasons.push('label:exact');
    } else {
      const aToks = Array.isArray(anchor.labelTokens) && anchor.labelTokens.length > 0
        ? anchor.labelTokens
        : tokenizeLabel(anchor.label);
      const cToks = tokenizeLabel(candidate.label);
      const sim = tokenSimilarity(aToks, cToks);
      const containsBoost = normAnchorLabel.length >= 4 && normCandLabel.length >= 4
        && (normCandLabel.includes(normAnchorLabel) || normAnchorLabel.includes(normCandLabel))
        ? 0.82
        : 0;
      const bestLabelSim = Math.max(sim, containsBoost);
      if (bestLabelSim > 0) {
        score += 0.32 * bestLabelSim;
        reasons.push(`label-sim:${bestLabelSim.toFixed(2)}`);
      }
    }
  }

  // 4. Href path match for links (0.20 when anchor has hrefPath)
  if (anchor.hrefPath) {
    weightTotal += 0.20;
    const candPath = candidate.href ? extractHrefPath(candidate.href) : '';
    if (candPath && candPath === anchor.hrefPath) {
      score += 0.20;
      reasons.push(`href:${candPath}`);
    } else if (candPath) {
      const pathSim = jaccardSimilarity(anchor.hrefPath.split('/').filter(Boolean), candPath.split('/').filter(Boolean));
      if (pathSim > 0) {
        score += 0.20 * pathSim;
        reasons.push(`href-sim:${pathSim.toFixed(2)}`);
      }
    }
  }

  // 5. Neighboring control context (0.14 when anchor has neighbors)
  if (Array.isArray(anchor.neighbors) && anchor.neighbors.length > 0 && Array.isArray(snapshot?.nodes)) {
    weightTotal += 0.14;
    const candIdx = snapshot.nodes.findIndex(n => n.ref === candidate.ref);
    const candNeighbors = [];
    if (candIdx >= 0) {
      for (const offset of [-2, -1, 1, 2]) {
        const nb = snapshot.nodes[candIdx + offset];
        if (nb?.label) candNeighbors.push(normalizeText(nb.label).slice(0, 48));
      }
    }
    const nbSim = jaccardSimilarity(anchor.neighbors, candNeighbors);
    if (nbSim > 0) {
      score += 0.14 * nbSim;
      reasons.push(`neighbors:${nbSim.toFixed(2)}`);
    }
  }

  // 6. Heading context match (0.08 when anchor has headings)
  if (Array.isArray(anchor.headings) && anchor.headings.length > 0 && Array.isArray(snapshot?.headings)) {
    weightTotal += 0.08;
    const snapHeadings = snapshot.headings.slice(0, 3).map(h => normalizeText(h.text).slice(0, 64)).filter(Boolean);
    const hSim = jaccardSimilarity(anchor.headings, snapHeadings);
    if (hSim > 0) {
      score += 0.08 * hSim;
      reasons.push(`headings:${hSim.toFixed(2)}`);
    }
  }

  const normalizedScore = weightTotal > 0 ? Number((score / weightTotal).toFixed(4)) : 0;
  return { node: candidate, score: normalizedScore, reasons };
}

export function validateHealedCandidate(step, candidate, options = {}) {
  const allowHealDestructive = options.allowHealDestructive === true;
  const isHeal = options.isHeal !== false;
  if (!candidate || candidate.actionable === false || candidate.hidden || candidate.disabled || candidate.obscuredBy) {
    return { ok: false, reason: 'Candidate is not actionable' };
  }
  const anchor = step.anchor;
  const roleCheck = rolesCompatible(anchor.role, candidate.role);
  if (!roleCheck.compatible) {
    return { ok: false, reason: `Incompatible target role "${candidate.role}" for expected "${anchor.role}"` };
  }
  const candPassword = Boolean(candidate.redacted || candidate.inputType === 'password');
  if (Boolean(anchor.isPassword) !== candPassword) {
    return { ok: false, reason: 'Refusing to match across password / non-password input boundary' };
  }
  const action = step.action;
  if (action === 'select' && candidate.tag !== 'select' && candidate.role !== 'combobox' && candidate.role !== 'listbox') {
    return { ok: false, reason: `Action "select" requires a combobox/select control, not "${candidate.role}"` };
  }
  if (action === 'fill' && !['textbox', 'searchbox', 'spinbutton'].includes(candidate.role)) {
    return { ok: false, reason: `Action "fill" requires a text input control, not "${candidate.role}"` };
  }
  if ((action === 'check' || action === 'uncheck') && !['checkbox', 'switch', 'radio'].includes(candidate.role)) {
    return { ok: false, reason: `Action "${action}" requires a toggle/checkbox control, not "${candidate.role}"` };
  }
  const candDestructive = isDestructiveLabel(candidate.label);
  if (isHeal) {
    if ((anchor.destructive || candDestructive) && !allowHealDestructive) {
      return { ok: false, destructiveBlocked: true, reason: `Refusing self-heal onto destructive control "${candidate.label}" without allowHealDestructive === true` };
    }
  } else if (!anchor.destructive && candDestructive && !allowHealDestructive) {
    return { ok: false, destructiveBlocked: true, reason: `Refusing execution on newly destructive target "${candidate.label}" without allowHealDestructive === true` };
  }
  return { ok: true };
}

/**
 * Resolve a step's semantic anchor against a live ARIA snapshot.
 * Returns one of:
 *  - { status: 'exact', tier: 0, node, confidence: 1.0, margin: 1.0, reasons }
 *  - { status: 'healed', tier: 1, node, confidence, margin, reasons, updatedAnchor }
 *  - { status: 'ambiguous', candidates, confidence, margin, reason }
 *  - { status: 'destructive_blocked', candidate, confidence, reason }
 *  - { status: 'not_found', reason, topCandidate }
 */
export function resolveSemanticAnchor(anchor, snapshot, options = {}) {
  const minConfidence = typeof options.minConfidence === 'number' && Number.isFinite(options.minConfidence)
    ? Math.min(0.99, Math.max(0.3, options.minConfidence))
    : 0.68;
  const ambiguityMargin = typeof options.ambiguityMargin === 'number' && Number.isFinite(options.ambiguityMargin)
    ? Math.min(0.5, Math.max(0.01, options.ambiguityMargin))
    : 0.12;
  // Strict boolean check: string "false" must NEVER grant destructive override!
  const allowHealDestructive = options.allowHealDestructive === true;

  const nodes = Array.isArray(snapshot?.nodes) ? snapshot.nodes : [];
  const actionableNodes = nodes.filter(n => n.actionable !== false && !n.hidden && !n.disabled && !n.obscuredBy);

  // Tier 0: Exact semantic match REQUIRES identifying evidence beyond bare role
  const normAnchorLabel = normalizeText(anchor.label);
  const hasIdentifyingEvidence = Boolean(normAnchorLabel || anchor.name || anchor.hrefPath);
  if (hasIdentifyingEvidence) {
    const exactMatches = actionableNodes.filter((n) => {
      if (String(n.role ?? '').toLowerCase() !== anchor.role) return false;
      if (Boolean(anchor.isPassword) !== Boolean(n.redacted || n.inputType === 'password')) return false;
      if (normAnchorLabel && normalizeText(n.label) !== normAnchorLabel) return false;
      if (anchor.name && String(n.name ?? '').toLowerCase() !== anchor.name.toLowerCase()) return false;
      if (anchor.hrefPath && extractHrefPath(n.href ?? '') !== anchor.hrefPath) return false;
      return true;
    });

    if (exactMatches.length === 1) {
      const matched = exactMatches[0];
      // Treat a newly destructive target (when anchor was not destructive) as a guarded change!
      if (!anchor.destructive && isDestructiveLabel(matched.label) && !allowHealDestructive) {
        return {
          status: 'destructive_blocked',
          candidate: matched,
          confidence: 1,
          margin: 1,
          reason: `Refusing execution on newly destructive target "${matched.label}" without allowHealDestructive === true`,
        };
      }
      return {
        status: 'exact',
        tier: 0,
        node: matched,
        confidence: 1,
        margin: 1,
        reasons: ['exact-semantic-match'],
      };
    }

    if (exactMatches.length > 1) {
      if ((anchor.destructive || exactMatches.some(m => isDestructiveLabel(m.label))) && !allowHealDestructive) {
        return {
          status: 'destructive_blocked',
          candidate: exactMatches[0],
          confidence: 1,
          margin: 0,
          reason: `Multiple exact destructive controls (${exactMatches.length}) matched "${anchor.label}"; refusing to guess`,
        };
      }
      return {
        status: 'ambiguous',
        confidence: 1,
        margin: 0,
        candidates: exactMatches.slice(0, 3).map(m => ({ ref: m.ref, role: m.role, label: m.label, score: 1 })),
        reason: `Ambiguous exact match: ${exactMatches.length} actionable controls matched (${anchor.role} "${anchor.label}")`,
      };
    }
  }

  // Tier 1: Weighted multi-signal heuristic self-healing across actionable nodes
  const scored = [];
  for (const cand of actionableNodes) {
    const res = scoreCandidate(anchor, cand, snapshot);
    if (res && res.score > 0) scored.push(res);
  }
  scored.sort((a, b) => b.score - a.score);

  if (scored.length === 0) {
    // Check if target exists but is obscured/disabled so caller gets accurate diagnostics
    const blockedMatch = nodes.find(n =>
      String(n.role ?? '').toLowerCase() === anchor.role
      && normAnchorLabel
      && normalizeText(n.label) === normAnchorLabel,
    );
    return {
      status: 'not_found',
      reason: blockedMatch
        ? `Matching element "${blockedMatch.label}" is not actionable (${blockedMatch.obscuredBy ? `obscured by ${blockedMatch.obscuredBy}` : blockedMatch.disabled ? 'disabled' : 'hidden'})`
        : `No actionable candidate matched semantic anchor (${anchor.role} "${anchor.label}")`,
      blockedNode: blockedMatch ?? null,
      topCandidate: null,
    };
  }

  const best = scored[0];
  const second = scored[1] ?? null;
  const margin = second ? Number((best.score - second.score).toFixed(4)) : best.score;

  // Destructive-action safety gate: NEVER silently heal destructive steps or onto a destructive control!
  const candidateIsDestructive = isDestructiveLabel(best.node.label);
  if ((anchor.destructive || candidateIsDestructive) && !allowHealDestructive) {
    return {
      status: 'destructive_blocked',
      candidate: best.node,
      confidence: best.score,
      margin,
      reason: `Refusing heuristic self-heal onto destructive control "${best.node.label}" without allowHealDestructive=true`,
    };
  }

  if (best.score < minConfidence) {
    return {
      status: 'not_found',
      reason: `Top healing candidate "${best.node.label}" scored ${best.score} (< minConfidence ${minConfidence})`,
      topCandidate: { ref: best.node.ref, label: best.node.label, score: best.score },
    };
  }

  if (second && margin < ambiguityMargin) {
    return {
      status: 'ambiguous',
      confidence: best.score,
      margin,
      candidates: scored.slice(0, 3).map(s => ({ ref: s.node.ref, role: s.node.role, label: s.node.label, score: s.score })),
      reason: `Ambiguous self-heal: "${best.node.label}" (${best.score}) vs "${second.node.label}" (${second.score}) margin ${margin} < ${ambiguityMargin}`,
    };
  }

  return {
    status: 'healed',
    tier: 1,
    node: best.node,
    confidence: best.score,
    margin,
    reasons: best.reasons,
    updatedAnchor: createSemanticAnchor(best.node, snapshot),
  };
}
