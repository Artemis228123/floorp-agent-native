/**
 * Pure zero-dependency Readability -> Agent-Friendly Markdown extractor.
 * Strips <script>, <style>, <svg>, <noscript>, boilerplate <nav>/<footer>/<aside>,
 * preserves <code>/<pre> literals (no entity double-decoding before tag strip),
 * preserves links inside headings, handles multi-<article> pages, deduplicates <=40 links,
 * and enforces strict finite maxChars truncation.
 */

import { clampFiniteInt, sanitizeControlChars } from '../protocol/schema.mjs';
import { computeSavingsReport } from './tokenizer.mjs';

const MAX_LINKS = 40;
const UNSAFE_SCHEME_RE = /^(?:javascript|data|vbscript):/i;

const ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  mdash: '—',
  ndash: '–',
  hellip: '...',
  copy: '©',
};

export function decodeHtmlEntities(input) {
  return String(input).replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (match, code) => {
    if (code[0] === '#') {
      const num = code[1] === 'x' || code[1] === 'X'
        ? Number.parseInt(code.slice(2), 16)
        : Number.parseInt(code.slice(1), 10);
      if (Number.isFinite(num) && num >= 0x20 && num <= 0x10ffff) {
        return String.fromCodePoint(num);
      }
      return '';
    }
    return ENTITIES[code.toLowerCase()] ?? match;
  });
}

function stripNoisyBlocks(html, keepChrome) {
  let out = String(html);
  out = out.replace(/<!--[\s\S]*?-->/g, ' ');
  out = out.replace(/<(script|style|noscript|template|svg|canvas|iframe|head)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  if (!keepChrome && /<(?:main|article)\b/i.test(out)) {
    out = out.replace(/<(nav|footer|aside)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  }
  return out;
}

function normalizeInline(text) {
  return sanitizeControlChars(text).replace(/\s+/g, ' ').trim();
}

function extractTitle(html) {
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (titleMatch?.[1]) return normalizeInline(decodeHtmlEntities(titleMatch[1]));
  const h1Match = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(html);
  if (h1Match?.[1]) return normalizeInline(decodeHtmlEntities(h1Match[1].replace(/<[^>]+>/g, ' ')));
  return '';
}

function extractMainFragment(html) {
  const mainMatch = /<main\b[^>]*>([\s\S]*?)<\/main>/i.exec(html);
  if (mainMatch?.[1]) return mainMatch[1];

  // Collect all top-level <article> blocks (avoid dropping items #2..N on feeds/threads)
  const articles = [];
  const articleTagRe = /<\/?article\b[^>]*>/gi;
  let depth = 0;
  let startIdx = -1;
  let m;
  while ((m = articleTagRe.exec(html)) !== null) {
    const isClose = m[0].startsWith('</');
    if (!isClose) {
      if (depth === 0) startIdx = m.index + m[0].length;
      depth++;
    } else if (depth > 0) {
      depth--;
      if (depth === 0 && startIdx >= 0) {
        articles.push(html.slice(startIdx, m.index));
        startIdx = -1;
      }
    }
  }
  if (articles.length > 0) return articles.join('\n\n');

  const bodyMatch = /<body\b[^>]*>([\s\S]*?)<\/body>/i.exec(html);
  if (bodyMatch?.[1]) return bodyMatch[1];
  return html;
}

/**
 * Convert raw HTML into token-efficient reading Markdown with a deduplicated link index.
 */
export function extractReadableMarkdown(rawHtml, options = {}) {
  const maxChars = clampFiniteInt(options.maxChars, 16_000, 64, 128_000, 'maxChars');
  const keepChrome = Boolean(options.keepChrome);
  const url = options.url ?? '';

  const title = extractTitle(rawHtml);
  const stripped = stripNoisyBlocks(rawHtml, keepChrome);
  const fragment = keepChrome ? stripped : extractMainFragment(stripped);

  const links = [];
  const linkIndexByHref = new Map();
  const registerLink = (hrefRaw, label) => {
    const cleanHref = normalizeInline(decodeHtmlEntities(hrefRaw));
    if (!cleanHref || UNSAFE_SCHEME_RE.test(cleanHref)) {
      return label;
    }
    let idx = linkIndexByHref.get(cleanHref);
    if (idx === undefined) {
      if (links.length >= MAX_LINKS) {
        // Never emit dangling [41]+ references that will not appear in ## Links
        return label || cleanHref;
      }
      idx = links.length + 1;
      linkIndexByHref.set(cleanHref, idx);
      links.push({ index: idx, href: cleanHref, label: label || cleanHref });
    }
    return label ? `${label} [${idx}]` : `[${idx}]`;
  };

  let md = fragment;

  // 1. Protect <pre> and <code> blocks BEFORE tag stripping or entity decoding so
  // literal examples like <code>&lt;div&gt;</code> are never destroyed or double-decoded!
  const protectedSlots = [];
  const stash = (rendered) => {
    const token = `\uE000SLOT${protectedSlots.length}\uE001`;
    protectedSlots.push(rendered);
    return token;
  };

  md = md.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi, (_m, inner) => {
    const code = sanitizeControlChars(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ''))).trim();
    return stash(`\n\`\`\`\n${code}\n\`\`\`\n`);
  });

  md = md.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_m, inner) => {
    const text = normalizeInline(decodeHtmlEntities(inner.replace(/<[^>]+>/g, '')));
    return text ? stash(`\`${text}\``) : '';
  });

  // 2. Extract links BEFORE headings so links inside <h1>..<h6> are preserved!
  md = md.replace(/<a\b[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi,
    (_m, h1, h2, h3, inner) => {
      const href = h1 ?? h2 ?? h3 ?? '';
      const label = normalizeInline(inner.replace(/<[^>]+>/g, ' '));
      return stash(registerLink(href, decodeHtmlEntities(label)));
    });

  // 3. Headings h1..h6 (leaving protected link/code slots intact!)
  md = md.replace(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, lvl, inner) => {
    const text = normalizeInline(inner.replace(/<[^>]+>/g, ' '));
    return text ? `\n${'#'.repeat(Number(lvl))} ${text}\n` : '';
  });

  // 4. Table rows
  md = md.replace(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi, (_m, rowInner) => {
    const cells = [];
    rowInner.replace(/<(?:td|th)\b[^>]*>([\s\S]*?)<\/(?:td|th)>/gi, (_cm, cellInner) => {
      cells.push(normalizeInline(cellInner.replace(/<[^>]+>/g, ' ')));
      return '';
    });
    return cells.length > 0 ? `\n| ${cells.join(' | ')} |\n` : '';
  });

  // 5. List items
  md = md.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_m, inner) => {
    const text = normalizeInline(inner.replace(/<[^>]+>/g, ' '));
    return text ? `\n- ${text}` : '';
  });

  // 6. Block separators, then strip remaining tags, THEN single-pass entity decode!
  md = md.replace(/<\/?(?:p|div|section|article|blockquote|header|hr|br|ul|ol|table|dl|dt|dd)\b[^>]*>/gi, '\n');
  md = md.replace(/<[^>]+>/g, ' ');
  md = decodeHtmlEntities(md);

  // 7. Restore protected <pre>, <code>, and link slots after tag stripping & entity decode
  // Repeat once in case a link slot was inside a heading or nested inline container
  for (let pass = 0; pass < 2; pass++) {
    md = md.replace(/\uE000SLOT(\d+)\uE001/g, (_m, idx) => protectedSlots[Number(idx)] ?? '');
  }

  const lines = md
    .split(/\r?\n/)
    .map(l => sanitizeControlChars(l).replace(/[ \t]+/g, ' ').trimEnd())
    .filter((line, idx, arr) => !(line === '' && (idx === 0 || arr[idx - 1] === '')));

  const headerLines = [];
  if (title) headerLines.push(`# ${title}`);
  if (url) headerLines.push(`URL: ${url}`);
  if (headerLines.length > 0) headerLines.push('');

  let body = [...headerLines, ...lines].join('\n').trim();
  if (links.length > 0) {
    const refLines = links.map(l => `[${l.index}] ${l.href}`);
    body += `\n\n## Links\n${refLines.join('\n')}`;
  }

  let truncated = false;
  if (body.length > maxChars) {
    const suffix = `\n...[truncated]`;
    const cut = Math.max(0, maxChars - suffix.length);
    body = cut > 0 ? `${body.slice(0, cut).trimEnd()}${suffix}`.slice(0, maxChars) : body.slice(0, maxChars);
    truncated = true;
  }

  return {
    mode: 'read',
    title,
    url,
    markdown: body,
    linkCount: links.length,
    truncated,
    savings: computeSavingsReport(rawHtml, body),
  };
}
