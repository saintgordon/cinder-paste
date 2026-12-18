import type { PasteMeta, PastePlaintext } from '../shared/format';
import { api, ApiError, downloadPaste } from './api';
import { copyButton } from './composer';
import { DecryptError, combinePasswordKey, fromB64url, keyFromFragment, passwordKeyBytes, unlock } from './crypto';
import { formatDate, formatRelative, h, svg } from './dom';
import { icons } from './icons';
import { highlightBlocks, langName, paintTokens, renderMarkdownFragment, tokenize } from './render';

const GONE = 'This paste does not exist, has expired, or was already read.';

/** `keyText` is the base64url key from the link, or null for password pastes. */
export async function renderViewer(main: HTMLElement, id: string, keyText: string | null) {
  main.replaceChildren(h('div', { class: 'state' }, h('p', { class: 'muted' }, 'Loading…')));

  let meta: PasteMeta;
  try {
    meta = await api.meta(id);
  } catch (e) {
    return notice(main, 'Nothing to show', e instanceof ApiError && e.status === 404 ? GONE : (e as Error).message);
  }

  // The key is held in memory; the address bar loses it once the paste is on screen (or at the burn gate).
  if (meta.hasPassword) {
    if (meta.burn) stripKey(id);
    return passwordGate(main, id, meta, keyText);
  }

  if (!keyText || !keyFromFragment(keyText)) return notice(main, 'This link is incomplete', 'The decryption key after the # is missing or damaged. Ask the sender for the full link.');

  // Derive fresh key bytes per attempt: openWith wipes them after import.
  const fresh = () => keyFromFragment(keyText)!;
  if (meta.burn) {
    stripKey(id);
    return burnGate(main, () => openWith(main, id, meta, fresh()));
  }
  return openWith(main, id, meta, fresh());
}

/** Remove the key from the address bar (keeps only the paste id). */
function stripKey(id: string) {
  if (location.hash !== `#${id}`) history.replaceState(null, '', `${location.pathname}#${id}`);
}

function notice(main: HTMLElement, title: string, text: string) {
  main.replaceChildren(
    h(
      'section',
      { class: 'state', 'aria-labelledby': 'state-title' },
      svg(icons.alert, 'icon state-icon'),
      h('h1', { id: 'state-title' }, title),
      h('p', {}, text),
      h('a', { class: 'btn btn-quiet', href: '/' }, svg(icons.plus), 'New paste'),
    ),
  );
}

function burnGate(main: HTMLElement, onOpen: () => void) {
  const btn = h('button', { type: 'button', class: 'btn btn-primary' }, 'Open and delete');
  btn.addEventListener('click', () => {
    btn.disabled = true;
    btn.textContent = 'Opening…';
    onOpen();
  });
  main.replaceChildren(
    h(
      'section',
      { class: 'state', 'aria-labelledby': 'state-title' },
      svg(icons.once, 'icon state-icon'),
      h('h1', { id: 'state-title' }, 'This paste can be read once'),
      h('p', {}, 'Opening it deletes it from the server for good. Make sure you are ready to read or copy it.'),
      btn,
    ),
  );
  btn.focus();
}

function passwordGate(main: HTMLElement, id: string, meta: PasteMeta, keyText: string | null) {
  const input = h('input', { id: 'unlock-password', class: 'input', type: 'password', autocomplete: 'off', 'data-lpignore': 'true', 'data-1p-ignore': 'true', 'data-bwignore': 'true', required: true, maxlength: 1024 });
  const btn = h('button', { type: 'submit', class: 'btn btn-primary' }, meta.burn ? 'Unlock and delete' : 'Unlock');
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const form = h(
    'form',
    { class: 'state unlock', 'aria-labelledby': 'state-title' },
    svg(icons.key, 'icon state-icon'),
    h('h1', { id: 'state-title' }, 'Enter the password'),
    h('p', {}, meta.burn ? 'This paste is password protected and will be deleted after it is opened.' : 'This paste is password protected. The sender should have shared the password with you separately.'),
    h('div', { class: 'unlock-row' }, h('label', { for: 'unlock-password', class: 'sr-only' }, 'Password'), input, btn),
    error,
  );
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!input.value) return;
    btn.disabled = true;
    btn.textContent = 'Unlocking…';
    error.hidden = true;
    try {
      let keyBytes = await passwordKeyBytes(input.value, fromB64url(meta.salt!), meta.iterations!);
      // New password pastes also need the random key from the link; older ones are password-only.
      const urlKey = keyText ? keyFromFragment(keyText) : null;
      if (urlKey) keyBytes = await combinePasswordKey(urlKey, keyBytes);
      await openWith(main, id, meta, keyBytes, true);
    } catch (err) {
      error.textContent = err instanceof ApiError || err instanceof DecryptError ? err.message : 'Could not unlock this paste.';
      if (err instanceof ApiError && err.status === 404) return notice(main, 'Nothing to show', GONE);
      error.hidden = false;
      btn.disabled = false;
      btn.textContent = meta.burn ? 'Unlock and delete' : 'Unlock';
      input.select();
    }
  });
  main.replaceChildren(form);
  input.focus();
}

async function openWith(main: HTMLElement, id: string, meta: PasteMeta, keyBytes: Uint8Array<ArrayBuffer>, rethrow = false) {
  try {
    const u = await unlock(keyBytes);
    const data = await downloadPaste(id, u.token, (done, total) => {
      if (total > 1) main.replaceChildren(h('div', { class: 'state' }, h('p', { class: 'muted', role: 'status' }, `Opening ${done} of ${total}…`)));
    });
    const paste = await u.decrypt(data.ciphertext, data.iv, { burn: meta.burn });
    // A burned paste's link is useless now; keep it out of history and screenshots.
    if (data.burned && location.hash) history.replaceState(null, '', location.pathname);
    else if (location.hash) stripKey(id);
    await showPaste(main, paste, meta, data.burned);
  } catch (e) {
    if (rethrow) throw e;
    if (e instanceof ApiError && e.status === 404) return notice(main, 'Nothing to show', GONE);
    if (e instanceof ApiError && e.status === 403) return notice(main, 'This link does not open this paste', 'The key in the link is wrong. Ask the sender for the full link.');
    notice(main, 'Could not open this paste', (e as Error).message);
  }
}

async function showPaste(main: HTMLElement, paste: PastePlaintext, meta: PasteMeta, burned: boolean) {
  const kindLabel = paste.kind === 'markdown' ? 'Markdown' : paste.kind === 'code' ? langName(paste.lang) : 'Plain text';
  const status = h(
    'ul',
    { class: 'status-items' },
    h('li', {}, svg(icons.doc), kindLabel),
    burned
      ? h('li', { class: 'is-warn' }, svg(icons.once), 'Deleted from the server. Copy it now if you need it.')
      : h('li', {}, svg(icons.clock), h('time', { datetime: new Date(meta.expiresAt).toISOString(), title: formatDate(meta.expiresAt) }, `Expires in ${formatRelative(meta.expiresAt - Date.now())}`)),
    meta.hasPassword ? h('li', {}, svg(icons.key), 'Password protected') : null,
  );

  const content = h('div', { class: 'paste-body' });
  let raw = false;
  const rawBtn = h('button', { type: 'button', class: 'btn btn-quiet', 'aria-pressed': 'false' }, 'Raw');
  rawBtn.hidden = paste.kind === 'text';
  rawBtn.addEventListener('click', async () => {
    raw = !raw;
    rawBtn.setAttribute('aria-pressed', String(raw));
    await paint();
  });

  const bar = h(
    'div',
    { class: 'status-bar' },
    status,
    h('div', { class: 'status-actions' }, rawBtn, copyButton(() => paste.body, 'Copy'), h('a', { class: 'btn btn-quiet', href: '/' }, svg(icons.plus), 'New')),
  );

  async function paint() {
    if (raw || paste.kind === 'text') {
      content.replaceChildren(h('pre', { class: 'plain', tabindex: 0 }, paste.body));
      return;
    }
    if (paste.kind === 'markdown') {
      const article = h('article', { class: 'markdown' }, renderMarkdownFragment(paste.body));
      content.replaceChildren(article);
      await highlightBlocks(article);
      return;
    }
    content.replaceChildren(codeView(paste.body, paste.lang));
  }

  main.replaceChildren(h('h1', { class: 'sr-only' }, `Paste: ${kindLabel}`), h('section', { class: 'paste' }, bar, content));
  await paint();
}

function codeView(body: string, lang?: string) {
  const lines = body.split('\n');
  const gutter = h('div', { class: 'gutter', 'aria-hidden': 'true' }, lines.map((_, i) => String(i + 1)).join('\n'));
  const code = h('code', {}, body);
  const pre = h('pre', { class: 'code-view', tabindex: 0, 'aria-label': `${langName(lang)} code` }, code);
  const wrap = h('div', { class: 'code-frame' }, gutter, pre);
  wrap.style.setProperty('--gutter-digits', String(Math.max(2, String(lines.length).length)));
  // Highlighting very large files would freeze the tab; show those as plain text.
  if (lang && body.length <= 300_000)
    void tokenize(body, lang)
      .then((t) => t && paintTokens(code, t))
      .catch(() => undefined);
  return wrap;
}
