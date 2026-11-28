/**
 * Gecko JSWindowActorChild running directly inside each tab's content process.
 * Zero DevTools / Zero CDP. Strict zero-memory-leak invariants:
 *  - WeakMap + bounded Map cleared automatically on `pagehide` and `didDestroy`
 *  - AbortController cleans up any transient listeners
 *  - Produces compact Readability Markdown or @eN interactive ARIA trees
 *  - Fails loudly on hidden, disabled, or modal-obscured targets
 *  - Detects human verification gates and signals handoff (NEVER attempts bypass)
 */

const MAX_NODES = 200;
const INTERACTIVE_SELECTOR = [
  'a[href]', 'button', 'input', 'select', 'textarea', 'summary',
  '[role="button"]', '[role="link"]', '[role="textbox"]', '[role="searchbox"]',
  '[role="checkbox"]', '[role="radio"]', '[role="switch"]', '[role="combobox"]',
  '[role="tab"]', '[role="menuitem"]', '[tabindex="0"]', '[contenteditable="true"]',
].join(',');

const HUMAN_GATE_RE = /verify\s+you\s+are\s+human|just\s+a\s+moment|checking\s+your\s+browser|cf-turnstile|g-recaptcha|h-captcha|two-factor\s+authentication/i;

export class AgentNativeChild extends JSWindowActorChild {
  #epoch = 0;
  #refToElem = new Map();
  #elemToRef = new WeakMap();
  #abort = new AbortController();

  #clearRefs() {
    this.#epoch++;
    this.#refToElem.clear();
    this.#elemToRef = new WeakMap();
  }

  handleEvent(event) {
    if (event.type === 'pagehide') {
      this.#clearRefs();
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
      case 'AgentNative:Act':
        return this.#performAction(message.data ?? {});
      case 'AgentNative:ClearRefs':
        this.#clearRefs();
        return { ok: true, epoch: this.#epoch };
      default:
        throw new Error(`Unknown AgentNativeChild message: ${message.name}`);
    }
  }

  #detectHumanGate(doc) {
    const bodyText = (doc.body?.innerText ?? '').slice(0, 4000);
    const hasChallengeFrame = Boolean(doc.querySelector('iframe[src*="turnstile"], iframe[src*="recaptcha"], iframe[src*="hcaptcha"]'));
    if (hasChallengeFrame || HUMAN_GATE_RE.test(bodyText)) {
      return {
        detected: true,
        reason: 'Human verification or interactive authentication gate detected; call tabs.handoffHuman.',
      };
    }
    return { detected: false, reason: null };
  }

  #extractReadable(options) {
    const doc = this.document;
    const maxChars = Math.min(Number(options.maxChars ?? 16000), 64000);
    const root = doc.querySelector('main, article') ?? doc.body;
    const title = (doc.title ?? '').trim();
    const url = doc.location?.href ?? '';
    const humanGate = this.#detectHumanGate(doc);

    const blocks = [];
    if (title) blocks.push(`# ${title}`);
    if (url) blocks.push(`URL: ${url}`);
    if (humanGate.detected) blocks.push('! Human verification gate detected — hand off tab to visible window.');
    blocks.push('');

    const links = [];
    const seenHref = new Map();
    const walker = doc.createTreeWalker(root, 5 /* SHOW_ELEMENT | SHOW_TEXT */);
    let node;
    while ((node = walker.nextNode())) {
      if (node.nodeType === 1) {
        const tag = node.tagName.toLowerCase();
        if (['script', 'style', 'noscript', 'svg', 'nav', 'footer'].includes(tag)) continue;
        if (/^h[1-6]$/.test(tag)) {
          const txt = node.textContent.replace(/\s+/g, ' ').trim();
          if (txt) blocks.push(`${'#'.repeat(Number(tag[1]))} ${txt}`);
        } else if (tag === 'a' && node.href && !node.href.startsWith('javascript:')) {
          if (!seenHref.has(node.href) && links.length < 40) {
            const idx = links.length + 1;
            seenHref.set(node.href, idx);
            links.push(`[${idx}] ${node.href}`);
          }
        } else if (tag === 'p' || tag === 'li' || tag === 'pre') {
          const txt = node.textContent.replace(/\s+/g, ' ').trim();
          if (txt) blocks.push(tag === 'li' ? `- ${txt}` : tag === 'pre' ? `\`\`\`\n${txt}\n\`\`\`` : txt);
        }
      }
    }

    let markdown = blocks.join('\n').trim();
    if (links.length > 0) markdown += `\n\n## Links\n${links.join('\n')}`;
    let truncated = false;
    if (markdown.length > maxChars) {
      markdown = `${markdown.slice(0, maxChars - 36)}\n...[truncated at ${maxChars} chars]`;
      truncated = true;
    }
    return { mode: 'read', title, url, humanGate, markdown, linkCount: links.length, truncated };
  }

  #checkActionability(el) {
    const win = this.contentWindow;
    const style = win.getComputedStyle(el);
    const hidden = style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0' || el.hidden;
    const disabled = Boolean(el.disabled) || el.getAttribute('aria-disabled') === 'true';
    const rect = el.getBoundingClientRect();
    const zeroSized = rect.width === 0 || rect.height === 0;
    let obscuredBy = null;
    if (!hidden && !zeroSized) {
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      if (cx >= 0 && cy >= 0 && cx <= win.innerWidth && cy <= win.innerHeight) {
        const topEl = this.document.elementFromPoint(cx, cy);
        if (topEl && topEl !== el && !el.contains(topEl) && !topEl.contains(el)) {
          obscuredBy = topEl.getAttribute('aria-label') || topEl.id || topEl.tagName.toLowerCase();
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

  #extractAriaSnapshot(options) {
    const doc = this.document;
    this.#clearRefs();
    const maxNodes = Math.min(Number(options.maxNodes ?? MAX_NODES), 500);
    const includeHidden = Boolean(options.includeHidden);
    const humanGate = this.#detectHumanGate(doc);

    const nodes = [];
    const elements = doc.querySelectorAll(INTERACTIVE_SELECTOR);
    for (const el of elements) {
      if (nodes.length >= maxNodes) break;
      const state = this.#checkActionability(el);
      if (state.hidden && !includeHidden) continue;
      const ref = `@e${nodes.length + 1}`;
      this.#refToElem.set(ref, el);
      this.#elemToRef.set(el, ref);

      const tag = el.tagName.toLowerCase();
      const role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'button' ? 'button' : tag === 'input' ? (el.type || 'textbox') : tag);
      const label = (el.getAttribute('aria-label') || el.innerText || el.placeholder || el.name || el.id || '')
        .replace(/\s+/g, ' ').trim().slice(0, 120);

      nodes.push({
        ref,
        role,
        tag,
        label,
        ...(el.value !== undefined && tag !== 'a' ? { value: String(el.value).slice(0, 120) } : {}),
        ...(el.href ? { href: String(el.href).slice(0, 200) } : {}),
        checked: Boolean(el.checked) || el.getAttribute('aria-checked') === 'true',
        ...state,
      });
    }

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
        if (n.value) flags.push(`val="${n.value}"`);
        return `${n.ref} ${n.role} "${n.label}"${flags.length ? ` [${flags.join(', ')}]` : ''}`;
      }),
    ];

    return {
      mode: 'act',
      snapshotVersion: this.#epoch,
      title: (doc.title ?? '').trim(),
      url: doc.location?.href ?? '',
      humanGate,
      nodes,
      text: lines.join('\n'),
    };
  }

  #performAction(data) {
    const { ref, action, value, expectedVersion } = data;
    if (expectedVersion !== undefined && expectedVersion !== this.#epoch) {
      return { ok: false, code: 'STALE_REF', error: `Stale snapshot version ${expectedVersion}; re-snapshot first.` };
    }
    const el = this.#refToElem.get(ref);
    if (!el || !el.isConnected) {
      return { ok: false, code: 'STALE_REF', error: `Element ${ref} is detached or expired; re-snapshot first.` };
    }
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

    if (action === 'click') {
      el.focus();
      el.click();
      return { ok: true, ref, action };
    }
    if (action === 'fill') {
      el.focus();
      el.value = String(value ?? '');
      el.dispatchEvent(new this.contentWindow.Event('input', { bubbles: true }));
      el.dispatchEvent(new this.contentWindow.Event('change', { bubbles: true }));
      return { ok: true, ref, action, value: el.value };
    }
    if (action === 'select') {
      el.value = String(value ?? '');
      el.dispatchEvent(new this.contentWindow.Event('change', { bubbles: true }));
      return { ok: true, ref, action, value: el.value };
    }
    return { ok: false, code: 'INVALID_ACTION', error: `Unsupported action: ${String(action)}` };
  }
}
