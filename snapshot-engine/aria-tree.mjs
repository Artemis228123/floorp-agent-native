/**
 * Compact Accessibility / Interactive Element Tree extractor with deterministic
 * short-lived refs (@e1, @e2...) and fail-fast visibility / occlusion metadata.
 * Uses a real quote-aware HTML tag tokenizer and ancestor stack:
 *  - Handles `>` inside quoted attribute values cleanly
 *  - Determines modal membership via real DOM ancestry (<dialog open> or aria-modal="true") — zero fixture-only attributes
 *  - Propagates ancestor hidden / display:none / aria-hidden="true"
 *  - Redacts <input type="password"> values from snapshots and text
 *  - Uses WeakRef-backed EphemeralRefRegistry so detached nodes are never strongly pinned
 */

import { clampFiniteInt, sanitizeControlChars } from '../protocol/schema.mjs';
import { decodeHtmlEntities } from './readability.mjs';
import { computeSavingsReport } from './tokenizer.mjs';

const INTERACTIVE_TAGS = new Set([
  'a', 'button', 'input', 'select', 'textarea', 'summary',
]);

const INTERACTIVE_ROLES = new Set([
  'button', 'link', 'textbox', 'searchbox', 'checkbox', 'radio', 'switch',
  'combobox', 'listbox', 'option', 'tab', 'menuitem', 'slider', 'spinbutton',
]);

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

const CHALLENGE_WIDGET_RE = /cf-turnstile|g-recaptcha|h-captcha|challenges\.cloudflare\.com|recaptcha\/api|hcaptcha\.com/i;
const CHALLENGE_TITLE_RE = /just\s+a\s+moment|attention\s+required|verify\s+you\s+are\s+human|security\s+check/i;
const CHALLENGE_HEADING_RE = /<h[1-3]\b[^>]*>[\s\S]*?(?:verify\s+you\s+are\s+human|checking\s+your\s+browser|complete\s+the\s+(?:security\s+)?captcha|two-factor\s+authentication)[\s\S]*?<\/h[1-3]>/i;

function parseAttributes(attrStr) {
  const attrs = Object.create(null);
  let i = 0;
  const len = attrStr.length;
  while (i < len) {
    while (i < len && /\s/.test(attrStr[i])) i++;
    if (i >= len || attrStr[i] === '/') break;
    const nameStart = i;
    while (i < len && !/[\s=/>]/.test(attrStr[i])) i++;
    const key = attrStr.slice(nameStart, i).toLowerCase();
    if (!key) { i++; continue; }
    while (i < len && /\s/.test(attrStr[i])) i++;
    let val = '';
    if (attrStr[i] === '=') {
      i++;
      while (i < len && /\s/.test(attrStr[i])) i++;
      if (attrStr[i] === '"' || attrStr[i] === "'") {
        const quote = attrStr[i++];
        const valStart = i;
        while (i < len && attrStr[i] !== quote) i++;
        val = attrStr.slice(valStart, i);
        if (i < len && attrStr[i] === quote) i++;
      } else {
        const valStart = i;
        while (i < len && !/[\s>]/.test(attrStr[i])) i++;
        val = attrStr.slice(valStart, i);
      }
    }
    attrs[key] = decodeHtmlEntities(val);
  }
  return attrs;
}

/**
 * Quote-aware HTML tag tokenizer that properly handles `>` inside quoted attribute values.
 */
function tokenizeHtmlTags(html) {
  const tokens = [];
  const len = html.length;
  let i = 0;
  while (i < len) {
    const lt = html.indexOf('<', i);
    if (lt < 0) break;
    if (html.startsWith('<!--', lt)) {
      const endComment = html.indexOf('-->', lt + 4);
      i = endComment >= 0 ? endComment + 3 : len;
      continue;
    }
    if (html[lt + 1] === '!' || html[lt + 1] === '?') {
      const gt = html.indexOf('>', lt + 2);
      i = gt >= 0 ? gt + 1 : len;
      continue;
    }
    const isClose = html[lt + 1] === '/';
    let pos = lt + (isClose ? 2 : 1);
    const nameStart = pos;
    while (pos < len && /[a-zA-Z0-9:-]/.test(html[pos])) pos++;
    const tag = html.slice(nameStart, pos).toLowerCase();
    if (!tag) {
      i = lt + 1;
      continue;
    }
    const attrStart = pos;
    let quote = null;
    while (pos < len) {
      const ch = html[pos];
      if (quote) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        break;
      }
      pos++;
    }
    if (pos >= len) break;
    const rawAttr = html.slice(attrStart, pos).trim();
    const selfClosing = !isClose && (rawAttr.endsWith('/') || VOID_TAGS.has(tag));
    const cleanAttr = rawAttr.endsWith('/') ? rawAttr.slice(0, -1) : rawAttr;
    tokens.push({
      isClose,
      tag,
      selfClosing,
      attrs: isClose ? null : parseAttributes(cleanAttr),
      start: lt,
      end: pos + 1,
    });
    i = pos + 1;
  }
  return tokens;
}

function inferRole(tag, attrs) {
  if (attrs.role) return attrs.role.toLowerCase();
  if (tag === 'a') return 'link';
  if (tag === 'button') return 'button';
  if (tag === 'select') return 'combobox';
  if (tag === 'textarea') return 'textbox';
  if (tag === 'summary') return 'button';
  if (tag === 'input') {
    const type = (attrs.type ?? 'text').toLowerCase();
    if (type === 'checkbox') return 'checkbox';
    if (type === 'radio') return 'radio';
    if (type === 'submit' || type === 'button' || type === 'reset' || type === 'file') return 'button';
    if (type === 'search') return 'searchbox';
    if (type === 'range') return 'slider';
    return 'textbox';
  }
  return tag;
}

function isHiddenByAttrs(attrs) {
  if ('hidden' in attrs) return true;
  if (attrs['aria-hidden'] === 'true') return true;
  if ((attrs.type ?? '').toLowerCase() === 'hidden') return true;
  const style = (attrs.style ?? '').toLowerCase();
  if (/display\s*:\s*none|visibility\s*:\s*hidden/.test(style)) return true;
  return false;
}

function isBlockingModalElement(tag, attrs) {
  if (isHiddenByAttrs(attrs)) return null;
  const isOpenDialog = tag === 'dialog' && 'open' in attrs;
  // Require explicit aria-modal="true" for ARIA dialogs (plain role="dialog" is non-modal!)
  const isAriaModal = attrs['aria-modal'] === 'true';
  if (!isOpenDialog && !isAriaModal) return null;
  return attrs['aria-label'] || attrs.id || 'blocking-modal';
}

export function detectHumanGate(rawHtml, url = '') {
  const stripped = String(rawHtml)
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|noscript)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(stripped);
  const title = titleMatch?.[1] ?? '';

  if (
    CHALLENGE_WIDGET_RE.test(stripped)
    || CHALLENGE_TITLE_RE.test(title)
    || CHALLENGE_HEADING_RE.test(stripped)
  ) {
    return {
      detected: true,
      reason: 'Page appears to present a human verification or interactive authentication gate. Use tabs.handoffHuman to surface this tab to the user.',
      url,
    };
  }
  return { detected: false, reason: null, url };
}

/**
 * Parse raw HTML into a compact interactive ARIA snapshot with short-lived @eN refs.
 */
export function buildAriaSnapshot(rawHtml, options = {}) {
  const url = options.url ?? '';
  const maxNodes = clampFiniteInt(options.maxNodes, 200, 1, 500, 'maxNodes');
  const includeHidden = Boolean(options.includeHidden);
  const snapshotVersion = clampFiniteInt(options.snapshotVersion, 1, 0, 1_000_000_000, 'snapshotVersion');

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(rawHtml);
  const title = titleMatch?.[1]
    ? sanitizeControlChars(decodeHtmlEntities(titleMatch[1])).replace(/\s+/g, ' ').trim()
    : '';

  const stripped = String(rawHtml)
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|noscript|template|svg)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');

  const humanGate = detectHumanGate(stripped, url);

  const headings = [];
  stripped.replace(/<h([1-3])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, lvl, inner) => {
    const text = sanitizeControlChars(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' '))).replace(/\s+/g, ' ').trim();
    if (text && headings.length < 12) headings.push({ level: Number(lvl), text });
    return '';
  });

  const tokens = tokenizeHtmlTags(stripped);

  // Pass 1: track visibility through real DOM ancestry to identify the top-most VISIBLE blocking modal
  let activeModal = null; // { tokenIdx, label }
  {
    const visStack = [];
    let visHiddenDepth = 0;
    for (let idx = 0; idx < tokens.length; idx++) {
      const tok = tokens[idx];
      if (tok.isClose) {
        for (let s = visStack.length - 1; s >= 0; s--) {
          if (visStack[s].tag === tok.tag) {
            for (let k = visStack.length - 1; k >= s; k--) {
              if (visStack.pop().hidden) visHiddenDepth--;
            }
            break;
          }
        }
        continue;
      }
      const attrs = tok.attrs;
      const selfHidden = isHiddenByAttrs(attrs) || (tok.tag === 'dialog' && !('open' in attrs));
      const effectivelyVisible = visHiddenDepth === 0 && !selfHidden;
      if (effectivelyVisible) {
        const label = isBlockingModalElement(tok.tag, attrs);
        if (label) activeModal = { tokenIdx: idx, label };
      }
      if (!tok.selfClosing) {
        visStack.push({ tag: tok.tag, hidden: selfHidden });
        if (selfHidden) visHiddenDepth++;
      }
    }
  }
  const blockingModal = activeModal?.label ?? null;

  // Pass 2: walk tag tokens maintaining real DOM ancestry stack (hidden + exact active modal identity)
  const stack = []; // { tag, hidden, isActiveModal }
  const nodes = [];
  let hiddenDepth = 0;
  let inActiveModalDepth = 0;

  for (let idx = 0; idx < tokens.length && nodes.length < maxNodes; idx++) {
    const tok = tokens[idx];
    if (tok.isClose) {
      for (let s = stack.length - 1; s >= 0; s--) {
        if (stack[s].tag === tok.tag) {
          for (let k = stack.length - 1; k >= s; k--) {
            const popped = stack.pop();
            if (popped.hidden) hiddenDepth--;
            if (popped.isActiveModal) inActiveModalDepth--;
          }
          break;
        }
      }
      continue;
    }

    const attrs = tok.attrs;
    const selfHidden = isHiddenByAttrs(attrs) || (tok.tag === 'dialog' && !('open' in attrs));
    const isActiveModal = Boolean(activeModal && idx === activeModal.tokenIdx);
    const effectiveHidden = hiddenDepth > 0 || selfHidden;
    const insideActiveModal = inActiveModalDepth > 0 || isActiveModal;

    if (!tok.selfClosing) {
      stack.push({ tag: tok.tag, hidden: selfHidden, isActiveModal });
      if (selfHidden) hiddenDepth++;
      if (isActiveModal) inActiveModalDepth++;
    }

    const role = inferRole(tok.tag, attrs);
    const contentEditable = 'contenteditable' in attrs && attrs.contenteditable.toLowerCase() !== 'false';
    const interactive = INTERACTIVE_TAGS.has(tok.tag)
      || INTERACTIVE_ROLES.has(role)
      || attrs.tabindex === '0'
      || contentEditable;

    if (!interactive) continue;
    if (tok.tag === 'a' && !attrs.href && !attrs.role) continue;
    if (effectiveHidden && !includeHidden) continue;

    // Extract inner text up to matching close tag (bounded scan)
    let innerRaw = '';
    if (!tok.selfClosing) {
      let depth = 1;
      for (let j = idx + 1; j < tokens.length; j++) {
        const nextTok = tokens[j];
        if (nextTok.tag === tok.tag) {
          if (!nextTok.isClose && !nextTok.selfClosing) depth++;
          else if (nextTok.isClose) {
            depth--;
            if (depth === 0) {
              innerRaw = stripped.slice(tok.end, nextTok.start);
              break;
            }
          }
        }
      }
    }

    const disabled = 'disabled' in attrs || attrs['aria-disabled'] === 'true';
    const obscuredBy = attrs['data-obscured-by']
      || (blockingModal && !insideActiveModal ? blockingModal : null);

    const innerText = sanitizeControlChars(decodeHtmlEntities(innerRaw.replace(/<[^>]+>/g, ' '))).replace(/\s+/g, ' ').trim();
    const label = sanitizeControlChars(
      attrs['aria-label'] || innerText || attrs.placeholder || attrs.title || attrs.name || attrs.id || '',
    ).replace(/\s+/g, ' ').trim().slice(0, 120);

    const inputType = tok.tag === 'input' ? (attrs.type ?? 'text').toLowerCase() : undefined;
    const isPassword = inputType === 'password';
    const safeValue = !isPassword && attrs.value !== undefined && tok.tag !== 'a'
      ? attrs.value.slice(0, 120)
      : undefined;

    const ref = `@e${nodes.length + 1}`;
    const node = {
      ref,
      role,
      tag: tok.tag,
      label,
      ...(attrs.name ? { name: attrs.name } : {}),
      ...(safeValue !== undefined ? { value: safeValue } : {}),
      ...(isPassword ? { redacted: true } : {}),
      ...(attrs.href ? { href: attrs.href.slice(0, 200) } : {}),
      ...(inputType ? { inputType } : {}),
      checked: 'checked' in attrs || attrs['aria-checked'] === 'true',
      disabled,
      hidden: effectiveHidden,
      obscuredBy,
      actionable: !effectiveHidden && !disabled && !obscuredBy,
    };
    nodes.push(node);
  }

  const lines = [];
  if (title) lines.push(`# ${title}`);
  if (url) lines.push(`url: ${url}`);
  if (humanGate.detected) lines.push(`! human_gate_detected: handoff required`);
  if (blockingModal) lines.push(`! modal_active: ${blockingModal}`);
  if (headings.length > 0) {
    lines.push('headings: ' + headings.map(h => `h${h.level}:"${h.text}"`).join(' | '));
  }
  for (const n of nodes) {
    const flags = [];
    if (n.disabled) flags.push('disabled');
    if (n.hidden) flags.push('hidden');
    if (n.obscuredBy) flags.push(`obscured:${n.obscuredBy}`);
    if (n.checked) flags.push('checked');
    if (n.redacted) flags.push('password:redacted');
    else if (n.value) flags.push(`val="${n.value}"`);
    if (n.href) flags.push(`href="${n.href}"`);
    const flagStr = flags.length > 0 ? ` [${flags.join(', ')}]` : '';
    lines.push(`${n.ref} ${n.role} "${n.label}"${flagStr}`);
  }

  const text = lines.join('\n');
  return {
    mode: 'act',
    snapshotVersion,
    title,
    url,
    humanGate,
    blockingModal,
    headings,
    nodes,
    text,
    savings: computeSavingsReport(rawHtml, text),
  };
}

/**
 * WeakRef-backed element ref registry:
 * Refs never strongly pin detached target objects; epoch reset clears all entries immediately.
 */
export class EphemeralRefRegistry {
  #epoch = 0;
  #refToWeak = new Map();

  reset() {
    this.#epoch++;
    this.#refToWeak.clear();
    return this.#epoch;
  }

  get epoch() {
    return this.#epoch;
  }

  get size() {
    let alive = 0;
    for (const [k, wr] of this.#refToWeak.entries()) {
      if (wr.deref() !== undefined) alive++;
      else this.#refToWeak.delete(k);
    }
    return alive;
  }

  bind(ref, targetObj) {
    if (!targetObj || typeof targetObj !== 'object') {
      throw new TypeError('Ref target must be an object/DOM node');
    }
    this.#refToWeak.set(ref, new WeakRef(targetObj));
  }

  resolve(ref, expectedEpoch = undefined) {
    if (expectedEpoch !== undefined && expectedEpoch !== this.#epoch) {
      return { ok: false, stale: true, reason: `Stale snapshot epoch ${expectedEpoch}; current is ${this.#epoch}` };
    }
    const wr = this.#refToWeak.get(ref);
    const target = wr?.deref();
    if (!target) {
      if (wr) this.#refToWeak.delete(ref);
      return { ok: false, stale: true, reason: `Unknown or expired element ref ${ref}` };
    }
    return { ok: true, target };
  }
}
