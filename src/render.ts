/**
 * Rendering decrypted content. Everything runs in the browser after
 * decryption; the server never sees plaintext.
 *
 * Markdown: markdown-it with raw HTML disabled, then DOMPurify (returning a
 * DOM fragment, so no string ever reaches innerHTML). Code: Shiki with the
 * JavaScript regex engine (no WASM, no eval), with token colours applied via
 * CSSOM so the strict CSP needs no inline styles.
 */
import MarkdownIt from 'markdown-it';
import footnote from 'markdown-it-footnote';
import DOMPurify from 'dompurify';
import type { HighlighterCore, ThemedToken } from 'shiki/core';
import { bundledLanguagesInfo } from 'shiki/langs';
import { h, svg } from './dom';
import { icons } from './icons';
import { deceptiveLinkHost, isDataImage } from './links';

/* ------------------------------- Languages -------------------------------- */

export interface LangInfo {
  id: string;
  name: string;
}

export const LANGUAGES: LangInfo[] = bundledLanguagesInfo.map((l) => ({ id: l.id, name: l.name })).sort((a, b) => a.name.localeCompare(b.name));

export const POPULAR = ['javascript', 'typescript', 'python', 'json', 'html', 'css', 'shellscript', 'sql', 'go', 'rust', 'java', 'c', 'cpp', 'csharp', 'php', 'ruby', 'swift', 'kotlin', 'yaml', 'dockerfile'];

const aliasMap = new Map<string, string>();
for (const l of bundledLanguagesInfo) {
  aliasMap.set(l.id.toLowerCase(), l.id);
  aliasMap.set(l.name.toLowerCase(), l.id);
  for (const a of l.aliases ?? []) aliasMap.set(a.toLowerCase(), l.id);
}

export function resolveLang(tag: string | undefined | null): string | null {
  if (!tag) return null;
  return aliasMap.get(tag.trim().toLowerCase()) ?? null;
}

export function langName(id: string | undefined): string {
  if (!id) return 'Plain text';
  return bundledLanguagesInfo.find((l) => l.id === id)?.name ?? id;
}

/* ------------------------------- Highlighter ------------------------------ */

let highlighterPromise: Promise<HighlighterCore> | null = null;

function highlighter() {
  highlighterPromise ??= (async () => {
    const [{ createHighlighterCore }, { createJavaScriptRegexEngine }, theme] = await Promise.all([
      import('shiki/core'),
      import('shiki/engine/javascript'),
      import('./theme'),
    ]);
    return createHighlighterCore({ themes: [theme.cinderTheme], langs: [], engine: createJavaScriptRegexEngine() });
  })();
  return highlighterPromise;
}

export async function tokenize(code: string, lang: string): Promise<ThemedToken[][] | null> {
  const id = resolveLang(lang);
  if (!id) return null;
  const hl = await highlighter();
  if (!hl.getLoadedLanguages().includes(id)) {
    const info = bundledLanguagesInfo.find((l) => l.id === id);
    if (!info) return null;
    await hl.loadLanguage(info.import);
  }
  return hl.codeToTokens(code, { lang: id, theme: 'cinder' }).tokens;
}

/** Fill a <code> element with coloured spans (CSSOM colours, no inline style markup). */
export function paintTokens(code: HTMLElement, lines: ThemedToken[][]) {
  code.replaceChildren();
  lines.forEach((line, i) => {
    const row = h('span', { class: 'line' });
    for (const t of line) {
      const span = document.createElement('span');
      span.textContent = t.content;
      if (t.color) span.style.color = t.color;
      if (t.fontStyle && t.fontStyle & 1) span.style.fontStyle = 'italic';
      if (t.fontStyle && t.fontStyle & 2) span.style.fontWeight = '600';
      row.append(span);
    }
    code.append(row);
    if (i < lines.length - 1) code.append('\n');
  });
}

/* -------------------------------- Markdown -------------------------------- */

const md = new MarkdownIt({ html: false, linkify: true, typographer: true, breaks: false }).use(footnote);

let hooked = false;
function purifier() {
  if (!hooked) {
    DOMPurify.addHook('afterSanitizeAttributes', (node) => {
      // data: images can be huge base64 bombs: never keep them.
      if (node.tagName === 'IMG' && isDataImage(node.getAttribute('src') ?? '')) node.removeAttribute('src');
      if (node.tagName === 'A') {
        const href = node.getAttribute('href') ?? '';
        if (/^https?:/i.test(href)) {
          node.setAttribute('target', '_blank');
          node.setAttribute('rel', 'noopener noreferrer nofollow');
        } else if (!href.startsWith('#')) {
          node.removeAttribute('href');
        }
      }
    });
    hooked = true;
  }
  return DOMPurify;
}

const PURIFY_CONFIG: import('dompurify').Config & { RETURN_DOM_FRAGMENT: true } = {
  RETURN_DOM_FRAGMENT: true,
  FORBID_TAGS: ['style', 'form', 'input', 'button', 'textarea', 'select', 'iframe', 'object', 'embed', 'svg', 'math', 'video', 'audio', 'source', 'link', 'meta', 'base'],
  FORBID_ATTR: ['style', 'srcset', 'formaction', 'xlink:href', 'action'],
  ALLOW_DATA_ATTR: false,
  ALLOW_ARIA_ATTR: false,
};

/** Markdown to a sanitized DOM fragment. */
export function renderMarkdownFragment(source: string): DocumentFragment {
  const html = md.render(source);
  const frag = purifier().sanitize(html, PURIFY_CONFIG) as unknown as DocumentFragment;
  postProcess(frag);
  return frag;
}

function postProcess(root: DocumentFragment) {
  // Remote images would leak the reader's IP to a third party (and the CSP blocks them anyway): show a link instead.
  for (const img of Array.from(root.querySelectorAll('img'))) {
    const src = img.getAttribute('src') ?? '';
    const alt = img.getAttribute('alt') || 'image';
    const note = h('span', { class: 'blocked-image' }, isDataImage(src) ? `Embedded image not loaded: ${alt}` : `Image not loaded: ${alt}`);
    if (/^https?:/i.test(src)) note.append(' (', h('a', { href: src, target: '_blank', rel: 'noopener noreferrer nofollow' }, 'open'), ')');
    img.replaceWith(note);
  }
  // Links whose text poses as a different site: show where they really go.
  for (const a of Array.from(root.querySelectorAll<HTMLAnchorElement>('a[href]'))) {
    const real = deceptiveLinkHost(a.textContent ?? '', a.getAttribute('href') ?? '');
    if (real) a.after(' ', h('span', { class: 'link-badge', title: 'The link text shows a different site than where it goes' }, `(→ ${real})`));
  }
  // GitHub-style task lists.
  for (const li of Array.from(root.querySelectorAll('li'))) {
    const first = li.firstChild?.nodeType === Node.TEXT_NODE ? li.firstChild : li.firstElementChild?.tagName === 'P' ? li.firstElementChild.firstChild : null;
    if (!first || first.nodeType !== Node.TEXT_NODE) continue;
    const m = /^\[( |x|X)\]\s+/.exec(first.textContent ?? '');
    if (!m) continue;
    first.textContent = (first.textContent ?? '').slice(m[0].length);
    const box = h('span', { class: `task-box${m[1] === ' ' ? '' : ' is-done'}`, role: 'img', 'aria-label': m[1] === ' ' ? 'Not done' : 'Done' });
    const parent = first.parentNode as HTMLElement;
    const text = h('span', { class: 'task-text' });
    while (first.nextSibling) text.append(first.nextSibling);
    text.prepend(first);
    parent.append(box, text);
    parent.classList.add('task-line');
    li.classList.add('task');
  }
  // Footnote back-links: an authored icon instead of the default glyph.
  for (const a of Array.from(root.querySelectorAll<HTMLAnchorElement>('a.footnote-backref'))) {
    a.replaceChildren(svg(icons.back));
    a.setAttribute('aria-label', 'Back to reference');
    // Keep the icon on the same line as the footnote's last word.
    let prev = a.previousSibling;
    if (prev?.nodeType === Node.TEXT_NODE && !(prev.textContent ?? '').trim()) {
      const gap = prev;
      prev = prev.previousSibling;
      gap.remove();
    }
    const glue = h('span', { class: 'nowrap' });
    if (prev?.nodeType === Node.TEXT_NODE) {
      const t = prev.textContent ?? '';
      const m = /(\S+)(\s*)$/.exec(t);
      if (m) {
        prev.textContent = t.slice(0, t.length - m[0].length);
        glue.append(m[1]! + '\u00a0');
      }
    } else if (prev) {
      glue.append(prev);
    }
    a.replaceWith(glue);
    glue.append(a);
  }
  // Wrap tables so wide ones scroll instead of breaking the layout.
  for (const table of Array.from(root.querySelectorAll('table'))) {
    const wrap = h('div', { class: 'table-wrap', tabindex: 0, role: 'region', 'aria-label': 'Table' });
    table.replaceWith(wrap);
    wrap.append(table);
  }
}

/** Highlight fenced code blocks inside rendered Markdown, after it is in the page. */
export async function highlightBlocks(root: ParentNode) {
  const blocks = Array.from(root.querySelectorAll<HTMLElement>('pre > code'));
  await Promise.all(
    blocks.map(async (code) => {
      const cls = Array.from(code.classList).find((c) => c.startsWith('language-'));
      const lang = cls?.slice('language-'.length);
      const pre = code.parentElement!;
      const label = lang ? langName(resolveLang(lang) ?? undefined) : null;
      if (label && resolveLang(lang)) pre.dataset.lang = label;
      if (!lang || (code.textContent ?? '').length > 300_000) return;
      try {
        const tokens = await tokenize(code.textContent ?? '', lang);
        if (tokens) paintTokens(code, tokens);
      } catch {
        /* leave the block as plain, escaped text */
      }
    }),
  );
}
