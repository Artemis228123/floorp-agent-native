/* global JSWindowActorChild, Cu */
/**
 * Gecko JSWindowActorChild running directly inside each tab's content process.
 * Zero DevTools / Zero CDP. Hardened against real-Gecko Fission/Xray & memory pitfalls:
 *  - WeakRef-backed ref map cleared on `pagehide` and `didDestroy` (never pins detached nodes)
 *  - Cu.cloneInto() on all content-window event & scroll init dicts and Cu.exportFunction() for MutationObserver
 *  - Privileged Timer.sys.mjs setTimeout/clearTimeout (immune to content window clobbering)
 *  - TreeWalker with NodeFilter.FILTER_REJECT (2) to prune script/style/svg/nav/footer subtrees
 *  - Hard visited-node and output-char budgets (NO full-document outerHTML or querySelectorAll('*'))
 *  - Safe handling of null doc.body, open Shadow DOM roots, and SVGAnimatedString hrefs
 *  - Redacts <input type="password"> values from snapshots and fill responses
 *  - Detects human verification gates and signals handoff (NEVER attempts bypass)
 */

import { clearInterval, clearTimeout, setInterval, setTimeout } from 'resource://gre/modules/Timer.sys.mjs';

const MAX_NODES_CAP = 500;
const MAX_VISITED_DOM_NODES = 6000;
const MAX_SHADOW_DEPTH = 6;
const MAX_WAIT_OBSERVERS = 16;
const MAX_RAW_HTML_CHARS = 128 * 1024;
const SKIP_READ_TAGS = new Set(['script', 'style', 'noscript', 'svg', 'nav', 'footer', 'template', 'iframe']);
const INTERACTIVE_TAGS = new Set(['a', 'button', 'input', 'select', 'textarea', 'summary']);
const INTERACTIVE_ROLES = new Set([
  'button', 'link', 'textbox', 'searchbox', 'checkbox', 'radio', 'switch',
  'combobox', 'listbox', 'option', 'tab', 'menuitem', 'slider', 'spinbutton',
]);

const CHALLENGE_WIDGET_RE = /cf-turnstile|g-recaptcha|h-captcha|challenges\.cloudflare\.com/i;
const CHALLENGE_TITLE_RE = /just\s+a\s+moment|attention\s+required|verify\s+you\s+are\s+human|security\s+check/i;

function clampInt(val, fallback, min, max) {
  if (val === undefined || val === null || val === '' || typeof val === 'boolean') return fallback;
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

function safeHref(el) {
  if (typeof el.href === 'string') return el.href;
  if (el.href && typeof el.href.baseVal === 'string') return el.href.baseVal;
  return el.getAttribute?.('href') ?? '';
}

function inferRole(el, tag) {
  const explicit = el.getAttribute?.('role');
  if (explicit) return explicit.toLowerCase();
  if (tag === 'a') return 'link';
  if (tag === 'button' || tag === 'summary') return 'button';
  if (tag === 'select') return 'combobox';
  if (tag === 'textarea') return 'textbox';
  if (tag === 'input') {
    const type = String(el.type ?? 'text').toLowerCase();
    if (type === 'checkbox') return 'checkbox';
    if (type === 'radio') return 'radio';
    if (type === 'submit' || type === 'button' || type === 'reset' || type === 'file') return 'button';
    if (type === 'search') return 'searchbox';
    if (type === 'range') return 'slider';
    return 'textbox';
  }
  return tag;
}

function estimateTokensCompact(text) {
  if (!text) return 0;
  return Math.max(1, Math.ceil(String(text).length / 4));
}

/**
 * Bounded single-node iterative DOM text collector:
 *  - Charges EVERY visited node (elements, comments, text nodes) against `visitBudget`
 *    so text-free subtrees can NEVER bypass the node scan ceiling.
 *  - Reads ONLY the remaining character allowance via `Text.substringData(0, take)`
 *    (NEVER accesses `.textContent` or full `.nodeValue` on huge text nodes!).
 */
function readBoundedTextSlice(textNode, maxTake) {
  if (!textNode || maxTake <= 0) return '';
  const len = typeof textNode.length === 'number' ? textNode.length : 0;
  const take = Math.min(maxTake, len);
  if (take <= 0) return '';
  if (typeof textNode.substringData === 'function') {
    return textNode.substringData(0, take);
  }
  return '';
}

function collectBoundedText(rootEl, maxChars, visitBudget) {
  if (!rootEl || maxChars <= 0 || visitBudget.remaining <= 0) return '';
  const parts = [];
  let collected = 0;
  const stack = [];
  if (rootEl.firstChild) stack.push(rootEl.firstChild);

  while (stack.length > 0 && collected < maxChars && visitBudget.remaining > 0) {
    const cur = stack.pop();
    if (!cur) continue;
    visitBudget.remaining--;

    // Push next sibling first so firstChild is processed in document order (LIFO)
    if (cur.nextSibling) stack.push(cur.nextSibling);

    if (cur.nodeType === 3) {
      const piece = readBoundedTextSlice(cur, maxChars - collected);
      if (piece) {
        parts.push(piece);
        collected += piece.length;
      }
    } else if (cur.nodeType === 1) {
      const tag = cur.tagName?.toLowerCase() ?? '';
      if (!SKIP_READ_TAGS.has(tag) && cur.firstChild) {
        stack.push(cur.firstChild);
      }
    }
  }
  return parts.join('').replace(/\s+/g, ' ').trim();
}

export class AgentNativeChild extends JSWindowActorChild {
  #epoch = 0;
  #refToWeak = new Map(); // ref -> WeakRef<Element>
  #abort = new AbortController();
  #pageHidden = false;

  #clearRefs() {
    this.#epoch++;
    this.#refToWeak.clear();
  }

  handleEvent(event) {
    if (event.type === 'pagehide') {
      this.#pageHidden = true;
      this.#clearRefs();
    } else if (event.type === 'pageshow') {
      this.#pageHidden = false;
    }
  }

  didDestroy() {
    this.#clearRefs();
    this.#abort.abort();
  }

  receiveMessage(message) {
    switch (message.name) {
      case 'AgentNative:Read':
        return this.#extractReadable(message.data ?? {});
      case 'AgentNative:Snapshot':
        return this.#extractAriaSnapshot(message.data ?? {});
      case 'AgentNative:RawHtml':
        return this.#extractBoundedRawHtml(message.data ?? {});
      case 'AgentNative:Act':
        return this.#performAction(message.data ?? {});
      case 'AgentNative:Upload':
        return this.#uploadFiles(message.data ?? {});
      case 'AgentNative:ViewportMetrics':
        return this.#getViewportMetrics();
      case 'AgentNative:WaitFor':
        return this.#waitForCondition(message.data ?? {});
      case 'AgentNative:ClearRefs':
        this.#clearRefs();
        return { ok: true, epoch: this.#epoch };
      default:
        throw new Error(`Unknown AgentNativeChild message: ${message.name}`);
    }
  }

  #detectHumanGate(doc) {
    const title = (doc.title ?? '').trim();
    const hasChallengeFrame = Boolean(doc.querySelector?.('iframe[src*="turnstile"], iframe[src*="recaptcha"], iframe[src*="hcaptcha"], .cf-turnstile, .g-recaptcha, .h-captcha'));
    // Bounded heading scan counting BOTH element & text-descendant visits (never reads el.textContent!)
    const headingParts = [];
    const scanRoot = doc.body ?? doc.documentElement;
    if (scanRoot && typeof doc.createTreeWalker === 'function') {
      const walker = doc.createTreeWalker(scanRoot, 1 /* SHOW_ELEMENT */);
      const budget = { remaining: 300 };
      let el;
      while (headingParts.length < 6 && budget.remaining > 0 && (el = walker.nextNode())) {
        budget.remaining--;
        const tag = el.tagName?.toLowerCase();
        if (tag === 'h1' || tag === 'h2') {
          const txt = collectBoundedText(el, 200, budget);
          if (txt) headingParts.push(txt);
        }
      }
    }
    const headingsText = headingParts.join(' ');
    if (hasChallengeFrame || CHALLENGE_TITLE_RE.test(title) || CHALLENGE_WIDGET_RE.test(headingsText) || /verify\s+you\s+are\s+human|two-factor\s+authentication/i.test(headingsText)) {
      return {
        detected: true,
        reason: 'Human verification or interactive authentication gate detected; call tabs.handoffHuman.',
      };
    }
    return { detected: false, reason: null };
  }

  /**
   * Incremental bounded HTML serializer so giant documents never materialize
   * a 50 MiB outerHTML string in RAM before slicing to 128 KiB.
   */
  #extractBoundedRawHtml(options) {
    const doc = this.document;
    const cap = clampInt(options.maxChars, MAX_RAW_HTML_CHARS, 1024, MAX_RAW_HTML_CHARS);
    const root = doc.documentElement;
    if (!root) {
      return { mode: 'rawHtml', url: doc.location?.href ?? '', truncated: false, html: '' };
    }
    const chunks = [];
    let used = 0;
    let truncated = false;
    let visited = 0;

    const push = (str) => {
      if (truncated || !str) return;
      if (used + str.length > cap) {
        chunks.push(str.slice(0, Math.max(0, cap - used)));
        used = cap;
        truncated = true;
        return;
      }
      chunks.push(str);
      used += str.length;
    };

    const serialize = (node) => {
      if (truncated || ++visited > MAX_VISITED_DOM_NODES) {
        truncated = true;
        return;
      }
      if (node.nodeType === 3) {
        const room = cap - used;
        const len = typeof node.length === 'number' ? node.length : 0;
        const piece = readBoundedTextSlice(node, room);
        push(piece);
        if (len > room) truncated = true;
        return;
      }
      if (node.nodeType !== 1) return;
      const tag = node.tagName.toLowerCase();
      let open = `<${tag}`;
      for (const attr of node.attributes ?? []) {
        if (tag === 'input' && String(node.type).toLowerCase() === 'password' && attr.name.toLowerCase() === 'value') {
          continue;
        }
        open += ` ${attr.name}="${String(attr.value).replace(/"/g, '&quot;')}"`;
      }
      open += '>';
      push(open);
      for (let child = node.firstChild; child && !truncated; child = child.nextSibling) {
        serialize(child);
      }
      push(`</${tag}>`);
    };

    serialize(root);
    return {
      mode: 'rawHtml',
      url: doc.location?.href ?? '',
      truncated,
      html: chunks.join(''),
    };
  }

  #extractReadable(options) {
    const doc = this.document;
    const maxChars = clampInt(options.maxChars, 16_000, 64, 64_000);
    const root = doc.querySelector?.('main, article') ?? doc.body ?? doc.documentElement;
    const title = (doc.title ?? '').trim();
    const url = doc.location?.href ?? '';
    const humanGate = this.#detectHumanGate(doc);

    if (!root) {
      return { mode: 'read', title, url, humanGate, markdown: '', linkCount: 0, truncated: false, savings: null };
    }

    const blocks = [];
    let charBudgetUsed = 0;
    let truncated = false;
    const pushBlock = (line) => {
      if (truncated || !line) return;
      if (charBudgetUsed + line.length + 1 > maxChars) {
        const room = Math.max(0, maxChars - charBudgetUsed - 16);
        if (room > 0) blocks.push(`${line.slice(0, room).trimEnd()}\n...[truncated]`);
        truncated = true;
        return;
      }
      blocks.push(line);
      charBudgetUsed += line.length + 1;
    };

    if (title) pushBlock(`# ${title}`);
    if (url) pushBlock(`URL: ${url}`);
    if (humanGate.detected) pushBlock('! Human verification gate detected — hand off tab to visible window.');
    pushBlock('');

    const links = [];
    const seenHref = new Map();
    const filter = {
      acceptNode(n) {
        const tag = n.tagName?.toLowerCase() ?? '';
        if (SKIP_READ_TAGS.has(tag)) return 2; // NodeFilter.FILTER_REJECT (prunes entire subtree!)
        return 1; // NodeFilter.FILTER_ACCEPT
      },
    };
    const walker = doc.createTreeWalker(root, 1 /* SHOW_ELEMENT */, filter);
    const visitBudget = { remaining: MAX_VISITED_DOM_NODES };
    let visited = 0;
    let traversedTextChars = 0;
    let node;
    while (!truncated && visitBudget.remaining > 0 && (node = walker.nextNode())) {
      visitBudget.remaining--;
      visited++;
      const tag = node.tagName.toLowerCase();
      if (/^h[1-6]$/.test(tag)) {
        const txt = collectBoundedText(node, 512, visitBudget);
        traversedTextChars += txt.length;
        if (txt) pushBlock(`${'#'.repeat(Number(tag[1]))} ${txt}`);
      } else if (tag === 'tr') {
        const cells = [];
        for (let cell = node.firstElementChild; cell && cells.length < 24 && visitBudget.remaining > 0; cell = cell.nextElementSibling) {
          visitBudget.remaining--;
          if (cell.tagName && /^(?:th|td)$/i.test(cell.tagName)) {
            cells.push(collectBoundedText(cell, 256, visitBudget));
          }
        }
        const row = cells.join(' | ');
        traversedTextChars += row.length;
        if (cells.length > 0) pushBlock(`| ${row} |`);
      } else if (tag === 'a') {
        const href = safeHref(node);
        if (href && !/^(?:javascript|data|vbscript):/i.test(href) && !seenHref.has(href) && links.length < 40) {
          const idx = links.length + 1;
          seenHref.set(href, idx);
          links.push(`[${idx}] ${href}`);
        }
      } else if (tag === 'p' || tag === 'li' || tag === 'pre') {
        const txt = collectBoundedText(node, 4096, visitBudget);
        traversedTextChars += txt.length;
        if (txt) pushBlock(tag === 'li' ? `- ${txt}` : tag === 'pre' ? `\`\`\`\n${txt}\n\`\`\`` : txt);
      }
    }

    if (links.length > 0 && !truncated) {
      pushBlock(`\n## Links\n${links.join('\n')}`);
    }

    const markdown = blocks.join('\n').trim();
    // Arithmetic-only bounded estimate (never walks full DOM text or allocates padding strings)
    const rawApproxChars = Math.max(markdown.length, traversedTextChars * 3 + visited * 40);
    const compactTokens = estimateTokensCompact(markdown);
    const rawTokens = Math.max(compactTokens, Math.ceil(rawApproxChars / 4));
    return {
      mode: 'read',
      title,
      url,
      humanGate,
      markdown,
      linkCount: links.length,
      truncated,
      savings: {
        estimator: 'live-dom-approx',
        rawChars: rawApproxChars,
        compactChars: markdown.length,
        rawTokens,
        compactTokens,
        tokenDelta: compactTokens - rawTokens,
        savedTokens: Math.max(0, rawTokens - compactTokens),
        reductionPercent: rawTokens > 0 ? Number(((Math.max(0, rawTokens - compactTokens) / rawTokens) * 100).toFixed(2)) : 0,
      },
    };
  }

  #checkActionability(el) {
    const win = this.contentWindow;
    const style = win.getComputedStyle(el);
    const hidden = style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0' || Boolean(el.hidden);
    const disabled = Boolean(el.disabled) || el.getAttribute?.('aria-disabled') === 'true';
    const rect = el.getBoundingClientRect();
    const zeroSized = rect.width === 0 || rect.height === 0;
    let obscuredBy = null;
    if (!hidden && !zeroSized) {
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      if (cx >= 0 && cy >= 0 && cx <= win.innerWidth && cy <= win.innerHeight) {
        // Walk into open shadow roots so controls inside Web Components are NOT falsely marked obscured by their shadow host!
        let topEl = this.document.elementFromPoint(cx, cy);
        let depth = 0;
        while (topEl && topEl !== el && topEl.shadowRoot && depth < MAX_SHADOW_DEPTH) {
          depth++;
          const inner = typeof topEl.shadowRoot.elementFromPoint === 'function'
            ? topEl.shadowRoot.elementFromPoint(cx, cy)
            : null;
          if (!inner || inner === topEl) break;
          topEl = inner;
        }
        if (topEl && topEl !== el && !el.contains(topEl) && !topEl.contains(el)) {
          obscuredBy = topEl.getAttribute?.('aria-label') || topEl.id || topEl.tagName.toLowerCase();
        }
      }
    }
    return {
      hidden: hidden || zeroSized,
      disabled,
      obscuredBy,
      actionable: !hidden && !zeroSized && !disabled && !obscuredBy,
    };
  }

  #computeAccessibleLabel(el, tag, isPassword, visitBudget) {
    const ariaLabel = el.getAttribute?.('aria-label');
    if (ariaLabel && ariaLabel.trim()) return ariaLabel.replace(/\s+/g, ' ').trim().slice(0, 120);

    const labelledBy = el.getAttribute?.('aria-labelledby');
    if (labelledBy && labelledBy.trim()) {
      const rootNode = typeof el.getRootNode === 'function' ? el.getRootNode() : this.document;
      const ids = labelledBy.trim().split(/\s+/).slice(0, 4);
      const parts = [];
      for (const id of ids) {
        const refEl = typeof rootNode?.getElementById === 'function' ? rootNode.getElementById(id) : this.document.getElementById?.(id);
        if (refEl) {
          const txt = collectBoundedText(refEl, 120, visitBudget);
          if (txt) parts.push(txt);
        }
      }
      if (parts.length > 0) return parts.join(' ').slice(0, 120);
    }

    // Standard HTML <label for="..."> or wrapping <label> association
    if (el.labels && el.labels.length > 0) {
      const labelTxt = collectBoundedText(el.labels[0], 120, visitBudget);
      if (labelTxt) return labelTxt.slice(0, 120);
    }

    if (tag !== 'input' && tag !== 'select' && tag !== 'textarea') {
      const textTxt = collectBoundedText(el, 120, visitBudget);
      if (textTxt) return textTxt.slice(0, 120);
    }

    if (!isPassword && tag === 'input') {
      const itype = String(el.type ?? 'text').toLowerCase();
      if ((itype === 'submit' || itype === 'button' || itype === 'reset') && el.value) {
        return String(el.value).replace(/\s+/g, ' ').trim().slice(0, 120);
      }
    }

    return String(el.placeholder || el.getAttribute?.('title') || el.name || el.id || '')
      .replace(/\s+/g, ' ').trim().slice(0, 120);
  }

  #isInteractiveElement(el) {
    const tag = el.tagName?.toLowerCase() ?? '';
    const role = inferRole(el, tag);
    const ce = el.getAttribute?.('contenteditable');
    const contentEditable = ce !== null && ce !== undefined && ce.toLowerCase() !== 'false';
    if (tag === 'a' && !safeHref(el) && !el.getAttribute?.('role')) return false;
    return INTERACTIVE_TAGS.has(tag)
      || INTERACTIVE_ROLES.has(role)
      || el.getAttribute?.('tabindex') === '0'
      || contentEditable;
  }

  #extractAriaSnapshot(options) {
    const doc = this.document;
    this.#clearRefs();
    const maxNodes = clampInt(options.maxNodes, 200, 1, MAX_NODES_CAP);
    const includeHidden = Boolean(options.includeHidden);
    const humanGate = this.#detectHumanGate(doc);
    const root = doc.body ?? doc.documentElement;
    const nodes = [];
    const headings = [];
    const labelBudget = { remaining: MAX_VISITED_DOM_NODES };
    let visited = 0;
    let truncated = false;

    const walkRoot = (container, shadowDepth = 0) => {
      if (!container || nodes.length >= maxNodes || shadowDepth > MAX_SHADOW_DEPTH) return;
      const walker = doc.createTreeWalker(container, 1 /* SHOW_ELEMENT */);
      let el;
      while (nodes.length < maxNodes && (el = walker.nextNode())) {
        if (++visited > MAX_VISITED_DOM_NODES) {
          truncated = true;
          return;
        }
        const tag = el.tagName?.toLowerCase() ?? '';
        if ((tag === 'h1' || tag === 'h2' || tag === 'h3') && headings.length < 6) {
          const htxt = collectBoundedText(el, 120, labelBudget);
          if (htxt) headings.push({ level: Number(tag[1]), text: htxt });
        }
        if (this.#isInteractiveElement(el)) {
          const state = this.#checkActionability(el);
          if (!state.hidden || includeHidden) {
            const ref = `@e${nodes.length + 1}`;
            this.#refToWeak.set(ref, new WeakRef(el));
            const role = inferRole(el, tag);
            const inputType = tag === 'input' ? String(el.type ?? 'text').toLowerCase() : undefined;
            const isPassword = inputType === 'password';
            const label = this.#computeAccessibleLabel(el, tag, isPassword, labelBudget);
            const href = tag === 'a' ? safeHref(el).slice(0, 200) : '';

            nodes.push({
              ref,
              role,
              tag,
              label,
              ...(el.name ? { name: String(el.name) } : {}),
              ...(!isPassword && el.value !== undefined && tag !== 'a' ? { value: String(el.value).slice(0, 120) } : {}),
              ...(isPassword ? { redacted: true } : {}),
              ...(href ? { href } : {}),
              ...(inputType ? { inputType } : {}),
              checked: Boolean(el.checked) || el.getAttribute?.('aria-checked') === 'true',
              ...state,
            });
          }
        }
        if (el.shadowRoot && shadowDepth < MAX_SHADOW_DEPTH && nodes.length < maxNodes) {
          walkRoot(el.shadowRoot, shadowDepth + 1);
        }
      }
    };

    if (root) walkRoot(root, 0);

    const lines = [
      `# ${(doc.title ?? '').trim()}`,
      `url: ${doc.location?.href ?? ''}`,
      ...(humanGate.detected ? ['! human_gate_detected: handoff required'] : []),
      ...nodes.map(n => {
        const flags = [];
        if (n.disabled) flags.push('disabled');
        if (n.hidden) flags.push('hidden');
        if (n.obscuredBy) flags.push(`obscured:${n.obscuredBy}`);
        if (n.checked) flags.push('checked');
        if (n.redacted) flags.push('password:redacted');
        else if (n.value) flags.push(`val="${n.value}"`);
        if (n.href) flags.push(`href="${n.href}"`);
        return `${n.ref} ${n.role} "${n.label}"${flags.length ? ` [${flags.join(', ')}]` : ''}`;
      }),
    ];

    const text = lines.join('\n');
    const compactTokens = estimateTokensCompact(text);
    const rawApproxTokens = Math.max(compactTokens, visited * 6);
    return {
      mode: 'act',
      snapshotVersion: this.#epoch,
      title: (doc.title ?? '').trim(),
      url: doc.location?.href ?? '',
      humanGate,
      headings,
      truncated,
      nodes,
      text,
      savings: {
        estimator: 'live-dom-approx',
        rawChars: rawApproxTokens * 4,
        compactChars: text.length,
        rawTokens: rawApproxTokens,
        compactTokens,
        tokenDelta: compactTokens - rawApproxTokens,
        savedTokens: Math.max(0, rawApproxTokens - compactTokens),
        reductionPercent: rawApproxTokens > 0 ? Number(((Math.max(0, rawApproxTokens - compactTokens) / rawApproxTokens) * 100).toFixed(2)) : 0,
      },
    };
  }

  #elementAtPointPiercingShadow(cx, cy) {
    let topEl = this.document.elementFromPoint(cx, cy);
    let depth = 0;
    while (topEl && topEl.shadowRoot && depth < MAX_SHADOW_DEPTH) {
      depth++;
      const inner = typeof topEl.shadowRoot.elementFromPoint === 'function'
        ? topEl.shadowRoot.elementFromPoint(cx, cy)
        : null;
      if (!inner || inner === topEl) break;
      topEl = inner;
    }
    return topEl;
  }

  #dispatchPointerOrMouse(target, kind, type, init) {
    if (!target) return;
    const win = this.contentWindow;
    const Ctor = kind === 'pointer'
      ? (win.PointerEvent ?? win.MouseEvent)
      : win.MouseEvent;
    if (typeof Ctor !== 'function') return;
    const opts = Cu.cloneInto(init, win);
    target.dispatchEvent(new Ctor(type, opts));
  }

  #getViewportMetrics() {
    const win = this.contentWindow;
    const doc = this.document;
    const de = doc.documentElement;
    const body = doc.body;
    const innerWidth = Math.max(1, Math.round(win.innerWidth || 0));
    const innerHeight = Math.max(1, Math.round(win.innerHeight || 0));
    const scrollWidth = Math.max(innerWidth, Math.round(de?.scrollWidth || 0), Math.round(body?.scrollWidth || 0));
    const scrollHeight = Math.max(innerHeight, Math.round(de?.scrollHeight || 0), Math.round(body?.scrollHeight || 0));
    return {
      innerWidth,
      innerHeight,
      scrollWidth,
      scrollHeight,
      scrollX: Math.round(win.scrollX || 0),
      scrollY: Math.round(win.scrollY || 0),
      devicePixelRatio: Number(win.devicePixelRatio || 1),
    };
  }

  #uploadFiles(data) {
    const { ref, files, expectedVersion, expectedOrigin, expectedUrl } = data;
    if (expectedVersion !== undefined && expectedVersion !== this.#epoch) {
      return { ok: false, code: 'STALE_REF', error: `Stale snapshot version ${expectedVersion}; re-snapshot first.` };
    }
    const el = this.#refToWeak.get(ref)?.deref();
    if (!el || !el.isConnected || el.ownerDocument !== this.document) {
      this.#refToWeak.delete(ref);
      return { ok: false, code: 'STALE_REF', error: `Element ${ref} is detached or expired; re-snapshot first.` };
    }
    const liveHref = this.document?.location?.href ?? '';
    if (expectedOrigin) {
      let liveOrigin = '';
      try { liveOrigin = new URL(liveHref).origin; } catch {}
      if (liveOrigin !== expectedOrigin) {
        return { ok: false, code: 'STALE_REF', error: 'Document origin changed before file upload.' };
      }
    }
    if (expectedUrl) {
      const canon = (raw) => {
        try { return new URL(String(raw)).href; } catch { return String(raw ?? ''); }
      };
      if (canon(liveHref) !== canon(expectedUrl)) {
        return { ok: false, code: 'STALE_REF', error: 'Document URL changed before file upload.' };
      }
    }
    const tag = el.tagName?.toLowerCase() ?? '';
    const inputType = tag === 'input' ? String(el.type ?? '').toLowerCase() : '';
    if (tag !== 'input' || inputType !== 'file') {
      return { ok: false, code: 'INVALID_ACTION', error: `page.upload requires an <input type="file"> control, not <${tag}${inputType ? ` type="${inputType}"` : ''}>` };
    }
    if (Boolean(el.disabled) || el.getAttribute?.('aria-disabled') === 'true') {
      return { ok: false, code: 'ELEMENT_NOT_ACTIONABLE', error: `Element ${ref} is disabled` };
    }
    if (!Array.isArray(files) || files.length === 0) {
      return { ok: false, code: 'INVALID_ACTION', error: 'page.upload requires at least one file payload' };
    }
    if (files.length > 1 && !el.multiple) {
      return { ok: false, code: 'INVALID_ACTION', error: `Element ${ref} does not accept multiple files (missing "multiple" attribute)` };
    }

    const win = this.contentWindow;
    const dt = new win.DataTransfer();
    const attached = [];
    for (const f of files) {
      const clonedBytes = Cu.cloneInto(f.bytes, win);
      const parts = new win.Array();
      parts.push(clonedBytes);
      const fileOpts = Cu.cloneInto({
        type: String(f.mimeType || 'application/octet-stream'),
        lastModified: Number.isFinite(Number(f.lastModified)) ? Number(f.lastModified) : Date.now(),
      }, win);
      const fileObj = new win.File(parts, String(f.name || 'upload.bin'), fileOpts);
      dt.items.add(fileObj);
      attached.push({
        name: String(fileObj.name),
        size: Number(fileObj.size),
        type: String(fileObj.type),
      });
    }
    el.files = dt.files;
    const evInit = Cu.cloneInto({ bubbles: true }, win);
    el.dispatchEvent(new win.Event('input', evInit));
    el.dispatchEvent(new win.Event('change', evInit));
    return { ok: true, ref, action: 'upload', files: attached };
  }

  #performAction(data) {
    const {
      ref,
      targetRef,
      action,
      value,
      key,
      deltaY,
      x,
      y,
      fromX,
      fromY,
      toX,
      toY,
      button,
      clickCount,
      steps,
      expectedVersion,
      expectedOrigin,
      expectedUrl,
      expectedPassword,
      _sensitiveStep,
    } = data;
    if (action === 'scroll') {
      const scrollOpts = Cu.cloneInto({ top: clampInt(deltaY, 480, -20_000, 20_000), behavior: 'instant' }, this.contentWindow);
      this.contentWindow.scrollBy(scrollOpts);
      return { ok: true, action: 'scroll', scrollY: this.contentWindow.scrollY };
    }
    const readCoord = (val) => {
      if (val === undefined || val === null || val === '' || typeof val === 'boolean') return null;
      const n = Number(val);
      if (!Number.isFinite(n)) return null;
      return Math.min(20_000, Math.max(-20_000, n));
    };
    const elementCenter = (node) => {
      const r = node.getBoundingClientRect();
      return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
    };
    if (action === 'clickAt') {
      const cx = readCoord(x);
      const cy = readCoord(y);
      if (cx === null || cy === null) {
        return { ok: false, code: 'INVALID_ACTION', error: 'Action "clickAt" requires finite numeric x and y coordinates' };
      }
      const btn = clampInt(button, 0, 0, 2);
      const clicks = clampInt(clickCount, 1, 1, 2);
      const hit = this.#elementAtPointPiercingShadow(cx, cy) ?? this.document.body ?? this.document.documentElement;
      if (!hit) {
        return { ok: false, code: 'ELEMENT_NOT_ACTIONABLE', error: `No target element found at (${cx}, ${cy})` };
      }
      const base = { bubbles: true, cancelable: true, composed: true, clientX: cx, clientY: cy, button: btn, buttons: btn === 2 ? 2 : btn === 1 ? 4 : 1 };
      this.#dispatchPointerOrMouse(hit, 'pointer', 'pointermove', { ...base, buttons: 0, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(hit, 'mouse', 'mousemove', { ...base, buttons: 0 });
      for (let d = 1; d <= clicks; d++) {
        this.#dispatchPointerOrMouse(hit, 'pointer', 'pointerdown', { ...base, detail: d, pointerId: 1, pointerType: 'mouse', isPrimary: true });
        this.#dispatchPointerOrMouse(hit, 'mouse', 'mousedown', { ...base, detail: d });
        this.#dispatchPointerOrMouse(hit, 'pointer', 'pointerup', { ...base, buttons: 0, detail: d, pointerId: 1, pointerType: 'mouse', isPrimary: true });
        this.#dispatchPointerOrMouse(hit, 'mouse', 'mouseup', { ...base, buttons: 0, detail: d });
        if (btn === 0) {
          this.#dispatchPointerOrMouse(hit, 'mouse', 'click', { ...base, buttons: 0, detail: d });
        }
      }
      if (btn === 0 && clicks === 2) {
        this.#dispatchPointerOrMouse(hit, 'mouse', 'dblclick', { ...base, buttons: 0, detail: 2 });
      } else if (btn === 2) {
        this.#dispatchPointerOrMouse(hit, 'mouse', 'contextmenu', { ...base, buttons: 0, detail: 1 });
      }
      return {
        ok: true,
        action: 'clickAt',
        x: cx,
        y: cy,
        button: btn,
        clickCount: clicks,
        targetTag: hit.tagName?.toLowerCase() ?? '',
        ...(hit.id ? { targetId: String(hit.id) } : {}),
      };
    }
    if (action === 'hover' && !ref) {
      const cx = readCoord(x);
      const cy = readCoord(y);
      if (cx === null || cy === null) {
        return { ok: false, code: 'INVALID_ACTION', error: 'Action "hover" requires either ref or finite numeric x and y coordinates' };
      }
      const hit = this.#elementAtPointPiercingShadow(cx, cy) ?? this.document.body ?? this.document.documentElement;
      if (!hit) {
        return { ok: false, code: 'ELEMENT_NOT_ACTIONABLE', error: `No target element found at (${cx}, ${cy})` };
      }
      const base = { bubbles: true, cancelable: true, composed: true, clientX: cx, clientY: cy, buttons: 0 };
      const noBubble = { bubbles: false, cancelable: false, composed: true, clientX: cx, clientY: cy, buttons: 0 };
      this.#dispatchPointerOrMouse(hit, 'pointer', 'pointerover', { ...base, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(hit, 'pointer', 'pointerenter', { ...noBubble, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(hit, 'mouse', 'mouseover', base);
      this.#dispatchPointerOrMouse(hit, 'mouse', 'mouseenter', noBubble);
      this.#dispatchPointerOrMouse(hit, 'pointer', 'pointermove', { ...base, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(hit, 'mouse', 'mousemove', base);
      return {
        ok: true,
        action: 'hover',
        x: cx,
        y: cy,
        targetTag: hit.tagName?.toLowerCase() ?? '',
      };
    }
    if (action === 'dragAndDrop') {
      const stepCount = clampInt(steps, 5, 1, 30);
      let srcEl = null;
      let dstEl = null;
      let sx = readCoord(fromX);
      let sy = readCoord(fromY);
      let dx = readCoord(toX);
      let dy = readCoord(toY);

      if (ref || targetRef) {
        if (expectedVersion !== undefined && expectedVersion !== this.#epoch) {
          return { ok: false, code: 'STALE_REF', error: `Stale snapshot version ${expectedVersion}; re-snapshot first.` };
        }
        if (ref) {
          srcEl = this.#refToWeak.get(ref)?.deref();
          if (!srcEl || !srcEl.isConnected || srcEl.ownerDocument !== this.document) {
            this.#refToWeak.delete(ref);
            return { ok: false, code: 'STALE_REF', error: `Source element ${ref} is detached or expired; re-snapshot first.` };
          }
          const srcState = this.#checkActionability(srcEl);
          if (!srcState.actionable) {
            return { ok: false, code: srcState.obscuredBy ? 'ELEMENT_OBSCURED' : 'ELEMENT_NOT_ACTIONABLE', error: `Source element ${ref} is not actionable` };
          }
          const c = elementCenter(srcEl);
          if (sx === null) sx = c.x;
          if (sy === null) sy = c.y;
        }
        if (targetRef) {
          dstEl = this.#refToWeak.get(targetRef)?.deref();
          if (!dstEl || !dstEl.isConnected || dstEl.ownerDocument !== this.document) {
            this.#refToWeak.delete(targetRef);
            return { ok: false, code: 'STALE_REF', error: `Target element ${targetRef} is detached or expired; re-snapshot first.` };
          }
          const dstState = this.#checkActionability(dstEl);
          if (!dstState.actionable) {
            return { ok: false, code: dstState.obscuredBy ? 'ELEMENT_OBSCURED' : 'ELEMENT_NOT_ACTIONABLE', error: `Target element ${targetRef} is not actionable` };
          }
          const c = elementCenter(dstEl);
          if (dx === null) dx = c.x;
          if (dy === null) dy = c.y;
        }
      }

      if (sx === null || sy === null || dx === null || dy === null) {
        return { ok: false, code: 'INVALID_ACTION', error: 'Action "dragAndDrop" requires either (ref + targetRef) or finite (fromX, fromY, toX, toY) coordinates' };
      }

      const startTarget = srcEl ?? this.#elementAtPointPiercingShadow(sx, sy) ?? this.document.body ?? this.document.documentElement;
      const endTarget = dstEl ?? this.#elementAtPointPiercingShadow(dx, dy) ?? startTarget;
      if (!startTarget || !endTarget) {
        return { ok: false, code: 'ELEMENT_NOT_ACTIONABLE', error: 'Unable to resolve dragAndDrop start or end element' };
      }

      const startInit = { bubbles: true, cancelable: true, composed: true, clientX: sx, clientY: sy, button: 0, buttons: 1 };
      this.#dispatchPointerOrMouse(startTarget, 'pointer', 'pointermove', { ...startInit, buttons: 0, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(startTarget, 'mouse', 'mousemove', { ...startInit, buttons: 0 });
      this.#dispatchPointerOrMouse(startTarget, 'pointer', 'pointerdown', { ...startInit, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(startTarget, 'mouse', 'mousedown', startInit);

      for (let i = 1; i <= stepCount; i++) {
        const ratio = i / stepCount;
        const mx = Math.round(sx + (dx - sx) * ratio);
        const my = Math.round(sy + (dy - sy) * ratio);
        const curTarget = (i === stepCount ? endTarget : (this.#elementAtPointPiercingShadow(mx, my) ?? startTarget));
        const moveInit = { bubbles: true, cancelable: true, composed: true, clientX: mx, clientY: my, button: 0, buttons: 1 };
        this.#dispatchPointerOrMouse(curTarget, 'pointer', 'pointermove', { ...moveInit, pointerId: 1, pointerType: 'mouse', isPrimary: true });
        this.#dispatchPointerOrMouse(curTarget, 'mouse', 'mousemove', moveInit);
      }

      const endInit = { bubbles: true, cancelable: true, composed: true, clientX: dx, clientY: dy, button: 0, buttons: 0 };
      this.#dispatchPointerOrMouse(endTarget, 'pointer', 'pointerup', { ...endInit, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(endTarget, 'mouse', 'mouseup', endInit);

      // Also dispatch HTML5 Drag-and-Drop events when DragEvent & DataTransfer are available (for Kanban/sortable lists)
      try {
        const win = this.contentWindow;
        if (typeof win.DragEvent === 'function' && typeof win.DataTransfer === 'function') {
          const dt = new win.DataTransfer();
          const dStart = Cu.cloneInto({ bubbles: true, cancelable: true, composed: true, clientX: sx, clientY: sy, dataTransfer: dt }, win, { wrapReflectors: true });
          const dEnd = Cu.cloneInto({ bubbles: true, cancelable: true, composed: true, clientX: dx, clientY: dy, dataTransfer: dt }, win, { wrapReflectors: true });
          startTarget.dispatchEvent(new win.DragEvent('dragstart', dStart));
          endTarget.dispatchEvent(new win.DragEvent('dragenter', dEnd));
          endTarget.dispatchEvent(new win.DragEvent('dragover', dEnd));
          endTarget.dispatchEvent(new win.DragEvent('drop', dEnd));
          startTarget.dispatchEvent(new win.DragEvent('dragend', dEnd));
        }
      } catch {
        // Pointer/mouse sequence already succeeded for canvas/slider widgets
      }

      return {
        ok: true,
        action: 'dragAndDrop',
        from: { x: sx, y: sy, ...(ref ? { ref } : {}) },
        to: { x: dx, y: dy, ...(targetRef ? { ref: targetRef } : {}) },
        steps: stepCount,
      };
    }
    if (expectedVersion !== undefined && expectedVersion !== this.#epoch) {
      return { ok: false, code: 'STALE_REF', error: `Stale snapshot version ${expectedVersion}; re-snapshot first.` };
    }
    const el = this.#refToWeak.get(ref)?.deref();
    if (!el || !el.isConnected) {
      this.#refToWeak.delete(ref);
      return { ok: false, code: 'STALE_REF', error: `Element ${ref} is detached or expired; re-snapshot first.` };
    }

    const canonicalFullUrl = (raw) => {
      try {
        return new URL(String(raw)).href;
      } catch {
        return String(raw ?? '');
      }
    };

    // Pin initial password parity for BOTH direct page.act calls AND routine actions
    const initialPassword = el.tagName?.toLowerCase() === 'input' && String(el.type ?? '').toLowerCase() === 'password';
    const effectiveExpectedPassword = expectedPassword !== undefined ? Boolean(expectedPassword) : initialPassword;

    const verifyActionInvariants = () => {
      if (!el.isConnected || el.ownerDocument !== this.document) {
        return { ok: false, code: 'STALE_REF', error: `Element ${ref} detached or changed document before action.` };
      }
      const liveHref = this.document?.location?.href ?? '';
      if (expectedOrigin) {
        let liveOrigin = '';
        try { liveOrigin = new URL(liveHref).origin; } catch {}
        if (liveOrigin !== expectedOrigin) {
          return { ok: false, code: 'STALE_REF', error: 'Document origin changed before action execution.' };
        }
      }
      if (expectedUrl) {
        if (canonicalFullUrl(liveHref) !== canonicalFullUrl(expectedUrl)) {
          return { ok: false, code: 'STALE_REF', error: 'Document URL (origin, path, query, or hash) changed before action execution.' };
        }
      }
      const livePassword = el.tagName?.toLowerCase() === 'input' && String(el.type ?? '').toLowerCase() === 'password';
      if (livePassword !== effectiveExpectedPassword) {
        return { ok: false, code: 'STALE_REF', error: 'Target control password state changed before action execution.' };
      }
      return { ok: true, livePassword };
    };

    const preCheck = verifyActionInvariants();
    if (!preCheck.ok) return preCheck;

    const state = this.#checkActionability(el);
    if (!state.actionable) {
      return {
        ok: false,
        code: state.obscuredBy ? 'ELEMENT_OBSCURED' : 'ELEMENT_NOT_ACTIONABLE',
        error: state.obscuredBy
          ? `Element ${ref} is obscured by "${state.obscuredBy}"`
          : `Element ${ref} is ${state.disabled ? 'disabled' : 'hidden'}`,
      };
    }

    const redactResponse = Boolean(_sensitiveStep || effectiveExpectedPassword || preCheck.livePassword);

    const focusTarget = () => {
      const hadDocFocus = Boolean(this.document.hasFocus?.());
      const rootNode = typeof el.getRootNode === 'function' ? el.getRootNode() : this.document;
      const wasActive = rootNode?.activeElement === el;
      el.focus();
      // In background/unfocused Gecko tabs, el.focus() updates activeElement without dispatching
      // synchronous focus/focusin events — dispatch them once so background tabs act like live tabs
      // AND focus-handler security invariants are enforced consistently in background mode too.
      if (!hadDocFocus && !wasActive && (rootNode?.activeElement === el || this.document.activeElement === el)) {
        const FocusEv = this.contentWindow.FocusEvent ?? this.contentWindow.Event;
        el.dispatchEvent(new FocusEv('focus', Cu.cloneInto({ bubbles: false, cancelable: false }, this.contentWindow)));
        el.dispatchEvent(new FocusEv('focusin', Cu.cloneInto({ bubbles: true, cancelable: false }, this.contentWindow)));
      }
    };

    if (action === 'click') {
      focusTarget();
      const postFocus = verifyActionInvariants();
      if (!postFocus.ok) return postFocus;
      el.click();
      return { ok: true, ref, action };
    }
    if (action === 'doubleClick') {
      focusTarget();
      const postFocus = verifyActionInvariants();
      if (!postFocus.ok) return postFocus;
      const c = elementCenter(el);
      const base = { bubbles: true, cancelable: true, composed: true, clientX: c.x, clientY: c.y, button: 0 };
      for (let d = 1; d <= 2; d++) {
        this.#dispatchPointerOrMouse(el, 'mouse', 'mousedown', { ...base, buttons: 1, detail: d });
        this.#dispatchPointerOrMouse(el, 'mouse', 'mouseup', { ...base, buttons: 0, detail: d });
        this.#dispatchPointerOrMouse(el, 'mouse', 'click', { ...base, buttons: 0, detail: d });
      }
      this.#dispatchPointerOrMouse(el, 'mouse', 'dblclick', { ...base, buttons: 0, detail: 2 });
      return { ok: true, ref, action, x: c.x, y: c.y };
    }
    if (action === 'hover') {
      const c = elementCenter(el);
      const base = { bubbles: true, cancelable: true, composed: true, clientX: c.x, clientY: c.y, buttons: 0 };
      const noBubble = { bubbles: false, cancelable: false, composed: true, clientX: c.x, clientY: c.y, buttons: 0 };
      this.#dispatchPointerOrMouse(el, 'pointer', 'pointerover', { ...base, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(el, 'pointer', 'pointerenter', { ...noBubble, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(el, 'mouse', 'mouseover', base);
      this.#dispatchPointerOrMouse(el, 'mouse', 'mouseenter', noBubble);
      this.#dispatchPointerOrMouse(el, 'pointer', 'pointermove', { ...base, pointerId: 1, pointerType: 'mouse', isPrimary: true });
      this.#dispatchPointerOrMouse(el, 'mouse', 'mousemove', base);
      return { ok: true, ref, action, x: c.x, y: c.y };
    }
    if (action === 'fill') {
      focusTarget();
      // Revalidate origin, full URL, connectivity, and password parity AFTER focus() handler runs!
      const postFocus = verifyActionInvariants();
      if (!postFocus.ok) return postFocus;
      const postState = this.#checkActionability(el);
      if (!postState.actionable) {
        return { ok: false, code: 'ELEMENT_NOT_ACTIONABLE', error: `Element ${ref} became non-actionable on focus` };
      }
      const writtenVal = String(value ?? '');
      el.value = writtenVal;
      const evInit = Cu.cloneInto({ bubbles: true }, this.contentWindow);
      el.dispatchEvent(new this.contentWindow.Event('input', evInit));
      el.dispatchEvent(new this.contentWindow.Event('change', evInit));
      const postDispatchPassword = el.tagName?.toLowerCase() === 'input' && String(el.type ?? '').toLowerCase() === 'password';
      return (redactResponse || postFocus.livePassword || postDispatchPassword)
        ? { ok: true, ref, action, redacted: true }
        : { ok: true, ref, action, value: writtenVal };
    }
    if (action === 'select') {
      const checkSelectControl = () => {
        const tag = el.tagName?.toLowerCase() ?? '';
        const role = inferRole(el, tag);
        return !redactResponse && (tag === 'select' || role === 'combobox' || role === 'listbox');
      };
      if (!checkSelectControl()) {
        const tag = el.tagName?.toLowerCase() ?? '';
        return { ok: false, code: 'INVALID_ACTION', error: `Action "select" requires a <select>/combobox control, not <${tag}>` };
      }
      focusTarget();
      const postFocus = verifyActionInvariants();
      if (!postFocus.ok) return postFocus;
      if (postFocus.livePassword || !checkSelectControl()) {
        return { ok: false, code: 'STALE_REF', error: 'Target control changed away from <select>/combobox during focus' };
      }
      const writtenVal = String(value ?? '');
      el.value = writtenVal;
      const evInit = Cu.cloneInto({ bubbles: true }, this.contentWindow);
      el.dispatchEvent(new this.contentWindow.Event('change', evInit));
      return { ok: true, ref, action, value: writtenVal };
    }
    if (action === 'check' || action === 'uncheck') {
      const desired = action === 'check';
      if (Boolean(el.checked) !== desired) {
        focusTarget();
        const postFocus = verifyActionInvariants();
        if (!postFocus.ok) return postFocus;
        el.click();
      }
      return { ok: true, ref, action, checked: Boolean(el.checked) };
    }
    if (action === 'pressKey') {
      const keyName = String(key ?? 'Enter');
      focusTarget();
      const postFocus = verifyActionInvariants();
      if (!postFocus.ok) return postFocus;
      const keyInit = Cu.cloneInto({ key: keyName, bubbles: true }, this.contentWindow);
      el.dispatchEvent(new this.contentWindow.KeyboardEvent('keydown', keyInit));
      el.dispatchEvent(new this.contentWindow.KeyboardEvent('keyup', keyInit));
      const postDispatchPassword = el.tagName?.toLowerCase() === 'input' && String(el.type ?? '').toLowerCase() === 'password';
      return (redactResponse || postFocus.livePassword || postDispatchPassword)
        ? { ok: true, ref, action, redacted: true }
        : { ok: true, ref, action, key: keyName };
    }
    return { ok: false, code: 'INVALID_ACTION', error: `Unsupported action: ${String(action)}` };
  }

  /**
   * Event-driven bounded DOM condition wait (`MutationObserver` + privileged `Timer.sys.mjs`).
   * Traverses & observes `doc.documentElement` plus open Shadow DOM roots (capped at 16 observers),
   * exports observer callbacks across Xray via `Cu.exportFunction`, and cleans up unconditionally
   * on match, timeout, error, `pagehide`, or `didDestroy`.
   */
  #waitForCondition(options) {
    if (this.#abort.signal.aborted || this.#pageHidden) {
      return Promise.resolve({
        ok: false,
        code: 'WAIT_TIMEOUT',
        navigated: true,
        matched: false,
        elapsedMs: 0,
        error: 'Page navigated or destroyed while waiting',
      });
    }
    const doc = this.document;
    const win = this.contentWindow;
    const timeoutMs = clampInt(options.timeoutMs, 5000, 50, 30_000);
    const urlContains = options.urlContains ? String(options.urlContains) : '';
    const textContains = options.textContains ? String(options.textContains).toLowerCase() : '';
    const roleFilter = options.role ? String(options.role).toLowerCase() : '';
    const labelContains = options.labelContains ? String(options.labelContains).toLowerCase() : '';
    const startMs = Date.now();

    const collectTextWithShadows = (container, maxChars, sharedBudget, foundShadows, depth = 0) => {
      if (!container || maxChars <= 0 || sharedBudget.remaining <= 0 || depth > MAX_SHADOW_DEPTH) return '';
      const parts = [];
      let collected = 0;
      const stack = [];
      if (container.firstChild) stack.push(container.firstChild);

      while (stack.length > 0 && collected < maxChars && sharedBudget.remaining > 0) {
        const cur = stack.pop();
        if (!cur) continue;
        sharedBudget.remaining--;
        if (cur.nextSibling) stack.push(cur.nextSibling);

        if (cur.nodeType === 3) {
          const piece = readBoundedTextSlice(cur, maxChars - collected);
          if (piece) {
            parts.push(piece);
            collected += piece.length;
          }
        } else if (cur.nodeType === 1) {
          const tag = cur.tagName?.toLowerCase() ?? '';
          if (cur.shadowRoot && depth < MAX_SHADOW_DEPTH) {
            if (foundShadows && foundShadows.size < MAX_WAIT_OBSERVERS) foundShadows.add(cur.shadowRoot);
            const shadowTxt = collectTextWithShadows(cur.shadowRoot, maxChars - collected, sharedBudget, foundShadows, depth + 1);
            if (shadowTxt) {
              parts.push(' ', shadowTxt, ' ');
              collected += shadowTxt.length + 2;
            }
          }
          if (!SKIP_READ_TAGS.has(tag) && cur.firstChild) {
            stack.push(cur.firstChild);
          }
        }
      }
      return parts.join('').replace(/\s+/g, ' ').trim();
    };

    const findElementWithShadows = (container, sharedBudget, foundShadows, depth = 0) => {
      if (!container || sharedBudget.remaining <= 0 || depth > MAX_SHADOW_DEPTH) return false;
      const walker = doc.createTreeWalker(container, 1 /* SHOW_ELEMENT */);
      let el;
      while (sharedBudget.remaining > 0 && (el = walker.nextNode())) {
        sharedBudget.remaining--;
        if (this.#isInteractiveElement(el)) {
          const tag = el.tagName.toLowerCase();
          const role = inferRole(el, tag);
          const roleOk = !roleFilter || role === roleFilter;
          let labelOk = !labelContains;
          if (roleOk && labelContains) {
            const label = (el.getAttribute?.('aria-label') || el.placeholder || el.name || collectBoundedText(el, 120, sharedBudget) || '').toLowerCase();
            labelOk = label.includes(labelContains);
          }
          if (roleOk && labelOk && this.#checkActionability(el).actionable) {
            return true;
          }
        }
        if (el.shadowRoot && depth < MAX_SHADOW_DEPTH) {
          if (foundShadows && foundShadows.size < MAX_WAIT_OBSERVERS) foundShadows.add(el.shadowRoot);
          if (findElementWithShadows(el.shadowRoot, sharedBudget, foundShadows, depth + 1)) {
            return true;
          }
        }
      }
      return false;
    };

    const checkNow = (foundShadows = null) => {
      const href = doc.location?.href ?? '';
      if (urlContains && !href.includes(urlContains)) return false;
      const root = doc.documentElement ?? doc.body;
      if (!root) return !textContains && !roleFilter && !labelContains;

      // Give text and element predicates independent bounded budgets so a large text pass
      // cannot starve an early matching interactive control!
      if (textContains) {
        const textBudget = { remaining: MAX_VISITED_DOM_NODES };
        const txt = collectTextWithShadows(root, 32_000, textBudget, foundShadows, 0).toLowerCase();
        if (!txt.includes(textContains)) return false;
      }
      if (roleFilter || labelContains) {
        const elemBudget = { remaining: MAX_VISITED_DOM_NODES };
        if (!findElementWithShadows(root, elemBudget, foundShadows, 0)) return false;
      }
      return true;
    };

    const initialShadows = new Set();
    if (checkNow(initialShadows)) {
      return Promise.resolve({ ok: true, matched: true, elapsedMs: 0, url: doc.location?.href ?? '' });
    }

    return new Promise((resolve) => {
      let settled = false;
      const observedTargets = new Set();
      const observers = [];
      let timer = null;
      let coalesceTimer = null;
      let urlPollInterval = null;

      const finish = (payload) => {
        if (settled) return;
        settled = true;
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        if (coalesceTimer !== null) {
          clearTimeout(coalesceTimer);
          coalesceTimer = null;
        }
        if (urlPollInterval !== null) {
          clearInterval(urlPollInterval);
          urlPollInterval = null;
        }
        for (const obs of observers) {
          try { obs.disconnect(); } catch {}
        }
        observers.length = 0;
        observedTargets.clear();
        this.#abort.signal.removeEventListener('abort', onAbort);
        try { win.removeEventListener('pagehide', onAbort); } catch {}
        if (urlContains) {
          try { win.removeEventListener('hashchange', onLocationChange); } catch {}
          try { win.removeEventListener('popstate', onLocationChange); } catch {}
        }
        resolve(payload);
      };

      const onAbort = () => {
        finish({ ok: false, code: 'WAIT_TIMEOUT', navigated: true, matched: false, elapsedMs: Date.now() - startMs, error: 'Page navigated or destroyed while waiting' });
      };

      const onLocationChange = () => {
        if (!settled && checkNow()) {
          finish({ ok: true, matched: true, elapsedMs: Date.now() - startMs, url: doc.location?.href ?? '' });
        }
      };

      this.#abort.signal.addEventListener('abort', onAbort, { once: true });
      try {
        win.addEventListener('pagehide', onAbort, { once: true });
        if (urlContains) {
          win.addEventListener('hashchange', onLocationChange);
          win.addEventListener('popstate', onLocationChange);
          // Bounded 100ms check catches SPA history.pushState/replaceState changes that emit no DOM mutation or popstate
          urlPollInterval = setInterval(onLocationChange, 100);
        }
      } catch (listenErr) {
        finish({ ok: false, code: 'WAIT_TIMEOUT', matched: false, elapsedMs: Date.now() - startMs, error: `Failed to register wait listeners: ${String(listenErr)}` });
        return;
      }

      const onMutate = () => {
        if (settled || coalesceTimer !== null) return;
        // Coalesce high-frequency DOM mutations using privileged Timer.sys.mjs
        coalesceTimer = setTimeout(() => {
          coalesceTimer = null;
          if (settled) return;
          const nextShadows = new Set();
          if (checkNow(nextShadows)) {
            finish({ ok: true, matched: true, elapsedMs: Date.now() - startMs, url: doc.location?.href ?? '' });
            return;
          }
          for (const sr of nextShadows) attachObserver(sr, false);
        }, 25);
      };

      let observeInit;
      let exportedCallback;
      try {
        observeInit = typeof Cu?.cloneInto === 'function'
          ? Cu.cloneInto({ childList: true, subtree: true, attributes: true, characterData: true }, win)
          : { childList: true, subtree: true, attributes: true, characterData: true };
        exportedCallback = typeof Cu?.exportFunction === 'function'
          ? Cu.exportFunction(onMutate, win)
          : onMutate;
      } catch (xrayErr) {
        finish({ ok: false, code: 'WAIT_TIMEOUT', matched: false, elapsedMs: Date.now() - startMs, error: `Failed to export wait observer callback: ${String(xrayErr)}` });
        return;
      }

      const attachObserver = (target, isPrimary) => {
        if (!target || settled || observedTargets.has(target) || observers.length >= MAX_WAIT_OBSERVERS) return true;
        if (typeof win.MutationObserver !== 'function') return true;
        try {
          const obs = new win.MutationObserver(exportedCallback);
          obs.observe(target, observeInit);
          observers.push(obs);
          observedTargets.add(target);
          return true;
        } catch (obsErr) {
          if (isPrimary) {
            finish({ ok: false, code: 'WAIT_TIMEOUT', matched: false, elapsedMs: Date.now() - startMs, error: `Failed to observe DOM mutations: ${String(obsErr)}` });
            return false;
          }
          return true;
        }
      };

      const primaryTarget = doc.documentElement ?? doc.body;
      if (primaryTarget && !attachObserver(primaryTarget, true)) {
        return;
      }
      for (const sr of initialShadows) {
        attachObserver(sr, false);
      }

      timer = setTimeout(() => {
        const matched = checkNow();
        finish(matched
          ? { ok: true, matched: true, elapsedMs: Date.now() - startMs, url: doc.location?.href ?? '' }
          : { ok: false, code: 'WAIT_TIMEOUT', matched: false, elapsedMs: Date.now() - startMs, error: `Timed out after ${timeoutMs}ms waiting for page condition` });
      }, timeoutMs);
    });
  }
}
