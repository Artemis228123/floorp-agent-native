/**
 * Pure zero-dependency Readability -> Agent-Friendly Markdown extractor.
 * Strips <script>, <style>, <svg>, <noscript>, boilerplate <nav>/<footer>/<aside>,
 * HTML comments, data URIs, and layout div soup, returning compact Markdown + numbered link index.
 */

import { sanitizeControlChars } from '../protocol/schema.mjs';
import { computeSavingsReport } from './tokenizer.mjs';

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
  // Strip comments and non-content elements
  out = out.replace(/<!--[\s\S]*?-->/g, ' ');
  out = out.replace(/<(script|style|noscript|template|svg|canvas|iframe|head)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');
  if (!keepChrome) {
    // Strip boilerplate landmarks when main/article exists
    if (/<(?:main|article)\b/i.test(out)) {
      out = out.replace(/<(nav|footer|aside)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ');
    }
  }
  return out;
}

function extractTitle(html) {
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (titleMatch?.[1]) return normalizeInline(decodeHtmlEntities(titleMatch[1]));
  const h1Match = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(html);
  if (h1Match?.[1]) return normalizeInline(decodeHtmlEntities(h1Match[1].replace(/<[^>]+>/g, ' ')));
  return '';
}

function normalizeInline(text) {
  return sanitizeControlChars(text).replace(/\s+/g, ' ').trim();
}

function extractMainFragment(html) {
  const mainMatch = /<main\b[^>]*>([\s\S]*?)<\/main>/i.exec(html);
  if (mainMatch?.[1]) return mainMatch[1];
  const articleMatch = /<article\b[^>]*>([\s\S]*?)<\/article>/i.exec(html);
  if (articleMatch?.[1]) return articleMatch[1];
  const bodyMatch = /<body\b[^>]*>([\s\S]*?)<\/body>/i.exec(html);
  if (bodyMatch?.[1]) return bodyMatch[1];
  return html;
}

/**
 * Convert raw HTML into token-efficient reading Markdown with a deduplicated link index.
 */
export function extractReadableMarkdown(rawHtml, options = {}) {
  const maxChars = options.maxChars ?? 16_000;
  const keepChrome = Boolean(options.keepChrome);
  const url = options.url ?? '';

  const title = extractTitle(rawHtml);
  const stripped = stripNoisyBlocks(rawHtml, keepChrome);
  const fragment = keepChrome ? stripped : extractMainFragment(stripped);

  const links = [];
  const linkIndexByHref = new Map();
  const registerLink = (href, label) => {
    const cleanHref = normalizeInline(decodeHtmlEntities(href));
    if (!cleanHref || cleanHref.startsWith('javascript:') || cleanHref.startsWith('data:')) {
      return label;
    }
    let idx = linkIndexByHref.get(cleanHref);
    if (idx === undefined) {
      idx = links.length + 1;
      linkIndexByHref.set(cleanHref, idx);
      links.push({ index: idx, href: cleanHref, label: label || cleanHref });
    }
    return label ? `${label} [${idx}]` : `[${idx}]`;
  };

  let md = fragment;

  // Preserve code blocks cleanly
  const codeBlocks = [];
  md = md.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi, (_m, inner) => {
    const code = sanitizeControlChars(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ''))).trim();
    const slot = `\uE000CODE${codeBlocks.length}\uE001`;
    codeBlocks.push(`\n\`\`\`\n${code}\n\`\`\`\n`);
    return slot;
  });

  // Inline code
  md = md.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_m, inner) => {
    const text = normalizeInline(decodeHtmlEntities(inner.replace(/<[^>]+>/g, '')));
    return text ? `\`${text}\`` : '';
  });

  // Headings h1..h6
  md = md.replace(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, lvl, inner) => {
    const text = normalizeInline(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')));
    return text ? `\n${'#'.repeat(Number(lvl))} ${text}\n` : '';
  });

  // Links with deduplicated numeric references to save huge URL tokens
  md = md.replace(/<a\b[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi,
    (_m, h1, h2, h3, inner) => {
      const href = h1 ?? h2 ?? h3 ?? '';
      const label = normalizeInline(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')));
      return registerLink(href, label);
    });

  // Simple table rows
  md = md.replace(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi, (_m, rowInner) => {
    const cells = [];
    rowInner.replace(/<(?:td|th)\b[^>]*>([\s\S]*?)<\/(?:td|th)>/gi, (_cm, cellInner) => {
      cells.push(normalizeInline(decodeHtmlEntities(cellInner.replace(/<[^>]+>/g, ' '))));
      return '';
    });
    return cells.length > 0 ? `\n| ${cells.join(' | ')} |\n` : '';
  });

  // List items
  md = md.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_m, inner) => {
    const text = normalizeInline(decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' ')));
    return text ? `\n- ${text}` : '';
  });

  // Block separators
  md = md.replace(/<\/?(?:p|div|section|article|blockquote|header|hr|br|ul|ol|table|dl|dt|dd)\b[^>]*>/gi, '\n');

  // Strip remaining tags
  md = md.replace(/<[^>]+>/g, ' ');
  md = decodeHtmlEntities(md);

  // Restore code blocks
  md = md.replace(/\uE000CODE(\d+)\uE001/g, (_m, idx) => codeBlocks[Number(idx)] ?? '');

  // Clean whitespace lines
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
    const refLines = links.slice(0, 40).map(l => `[${l.index}] ${l.href}`);
    body += `\n\n## Links\n${refLines.join('\n')}`;
  }

  let truncated = false;
  if (body.length > maxChars) {
    body = `${body.slice(0, Math.max(200, maxChars - 36)).trimEnd()}\n...[truncated at ${maxChars} chars]`;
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
