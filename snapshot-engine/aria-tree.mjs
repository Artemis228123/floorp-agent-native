/**
 * Compact Accessibility / Interactive Element Tree extractor with deterministic
 * short-lived refs (@e1, @e2...) and fail-fast visibility / occlusion metadata.
 * Mirrors the in-browser JSWindowActorChild DOM walker so both live Floorp tabs
 * and offline/headless tests produce identical token-compact output.
 */

import { sanitizeControlChars } from '../protocol/schema.mjs';
import { decodeHtmlEntities } from './readability.mjs';
import { computeSavingsReport } from './tokenizer.mjs';

const INTERACTIVE_TAGS = new Set([
  'a', 'button', 'input', 'select', 'textarea', 'details', 'summary', 'option',
]);

const INTERACTIVE_ROLES = new Set([
  'button', 'link', 'textbox', 'searchbox', 'checkbox', 'radio', 'switch',
  'combobox', 'listbox', 'option', 'tab', 'menuitem', 'slider', 'spinbutton',
]);

const HUMAN_GATE_PATTERNS = [
  /verify\s+you\s+are\s+human/i,
  /just\s+a\s+moment/i,
  /checking\s+your\s+browser/i,
  /complete\s+the\s+(?:security\s+)?captcha/i,
  /cf-turnstile|g-recaptcha|h-captcha/i,
  /two-factor\s+authentication|enter\s+(?:your\s+)?(?:2fa|mfa|verification)\s+code/i,
];

function parseAttributes(attrStr) {
  const attrs = Object.create(null);
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs[key] = decodeHtmlEntities(val);
  }
  return attrs;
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
    if (type === 'submit' || type === 'button' || type === 'reset') return 'button';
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

function detectBlockingModal(html) {
  const modalMatch = /<(?:div|dialog|section)\b([^>]*\b(?:role\s*=\s*["']dialog["']|aria-modal\s*=\s*["']true["']|data-blocking-modal\s*=\s*["']true["'])[^>]*)>/i.exec(html);
  if (!modalMatch) return null;
  const attrs = parseAttributes(modalMatch[1] ?? '');
  if (isHiddenByAttrs(attrs)) return null;
  return attrs['aria-label'] || attrs.id || 'blocking-modal';
}

export function detectHumanGate(rawHtml, url = '') {
  const stripped = String(rawHtml).replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ');
  for (const re of HUMAN_GATE_PATTERNS) {
    if (re.test(stripped)) {
      return {
        detected: true,
        reason: 'Page appears to present a human verification or interactive authentication gate. Use tabs.handoffHuman to surface this tab to the user.',
        url,
      };
    }
  }
  return { detected: false, reason: null, url };
}

/**
 * Parse raw HTML into a compact interactive ARIA snapshot with short-lived @eN refs.
 */
export function buildAriaSnapshot(rawHtml, options = {}) {
  const url = options.url ?? '';
  const maxNodes = options.maxNodes ?? 200;
  const includeHidden = Boolean(options.includeHidden);
  const snapshotVersion = options.snapshotVersion ?? 1;

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(rawHtml);
  const title = titleMatch?.[1]
    ? sanitizeControlChars(decodeHtmlEntities(titleMatch[1])).replace(/\s+/g, ' ').trim()
    : '';

  const stripped = String(rawHtml)
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|noscript|template|svg)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');

  const blockingModal = detectBlockingModal(stripped);
  const humanGate = detectHumanGate(stripped, url);

  // Extract headings for landmark context
  const headings = [];
  stripped.replace(/<h([1-3])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, lvl, inner) => {
    const text = sanitizeControlChars(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' '))).replace(/\s+/g, ' ').trim();
    if (text && headings.length < 12) headings.push({ level: Number(lvl), text });
    return '';
  });

  // Extract interactive elements in document order without swallowing outer container tags (<html>, <body>, <main>, <div>)
  const VOID_TAGS = new Set(['input', 'img', 'br', 'hr', 'meta', 'link', 'area', 'base', 'col', 'embed', 'param', 'source', 'track', 'wbr']);
  const nodes = [];
  const openTagRe = /<([a-zA-Z][a-zA-Z0-9-]*)\b([^>]*?)\s*(\/?)>/gi;
  let match;
  while ((match = openTagRe.exec(stripped)) !== null && nodes.length < maxNodes) {
    const tag = match[1].toLowerCase();
    const attrStr = match[2] ?? '';
    const selfClosing = match[3] === '/' || VOID_TAGS.has(tag);
    const attrs = parseAttributes(attrStr);
    const role = inferRole(tag, attrs);
    const interactive = INTERACTIVE_TAGS.has(tag)
      || INTERACTIVE_ROLES.has(role)
      || attrs.tabindex === '0'
      || 'contenteditable' in attrs;

    if (!interactive) continue;
    if (tag === 'a' && !attrs.href && !attrs.role) continue;

    let innerRaw = '';
    if (!selfClosing) {
      const closeRe = new RegExp(`</${tag}\\s*>`, 'i');
      const rest = stripped.slice(openTagRe.lastIndex);
      const closeMatch = closeRe.exec(rest);
      if (closeMatch) {
        innerRaw = rest.slice(0, closeMatch.index);
      }
    }

    const hidden = isHiddenByAttrs(attrs);
    if (hidden && !includeHidden) continue;

    const disabled = 'disabled' in attrs || attrs['aria-disabled'] === 'true';
    const obscuredBy = attrs['data-obscured-by']
      || (blockingModal && !('data-in-modal' in attrs) ? blockingModal : null);

    const innerText = sanitizeControlChars(decodeHtmlEntities(innerRaw.replace(/<[^>]+>/g, ' '))).replace(/\s+/g, ' ').trim();
    const label = sanitizeControlChars(
      attrs['aria-label'] || innerText || attrs.placeholder || attrs.title || attrs.name || attrs.id || '',
    ).replace(/\s+/g, ' ').trim().slice(0, 120);

    const ref = `@e${nodes.length + 1}`;
    const node = {
      ref,
      role,
      tag,
      label,
      ...(attrs.name ? { name: attrs.name } : {}),
      ...(attrs.value !== undefined && tag !== 'a' ? { value: attrs.value.slice(0, 120) } : {}),
      ...(attrs.href ? { href: attrs.href.slice(0, 200) } : {}),
      ...(attrs.type && tag === 'input' ? { inputType: attrs.type.toLowerCase() } : {}),
      checked: 'checked' in attrs || attrs['aria-checked'] === 'true',
      disabled,
      hidden,
      obscuredBy,
      actionable: !hidden && !disabled && !obscuredBy,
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
    if (n.value) flags.push(`val="${n.value}"`);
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
 * WeakMap-based element ref registry (mirrors in-browser WeakMap<Element, string>
 * + epoch invalidation so detached DOM nodes can never leak memory).
 */
export class EphemeralRefRegistry {
  #epoch = 0;
  #refToTarget = new Map();
  #targetToRef = new WeakMap();

  reset() {
    this.#epoch++;
    this.#refToTarget.clear();
    this.#targetToRef = new WeakMap();
    return this.#epoch;
  }

  get epoch() {
    return this.#epoch;
  }

  get size() {
    return this.#refToTarget.size;
  }

  bind(ref, targetObj) {
    if (!targetObj || typeof targetObj !== 'object') {
      throw new TypeError('Ref target must be an object/DOM node');
    }
    this.#refToTarget.set(ref, targetObj);
    this.#targetToRef.set(targetObj, ref);
  }

  resolve(ref, expectedEpoch = undefined) {
    if (expectedEpoch !== undefined && expectedEpoch !== this.#epoch) {
      return { ok: false, stale: true, reason: `Stale snapshot epoch ${expectedEpoch}; current is ${this.#epoch}` };
    }
    const target = this.#refToTarget.get(ref);
    if (!target) {
      return { ok: false, stale: true, reason: `Unknown or expired element ref ${ref}` };
    }
    return { ok: true, target };
  }
}
