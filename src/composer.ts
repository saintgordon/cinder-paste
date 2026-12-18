import { DEFAULT_EXPIRY, EXPIRY_OPTIONS, MAX_PADDED_BYTES, type ContentKind, type ExpiryId } from '../shared/format';
import { api, ApiError, uploadPaste } from './api';
import { MIN_PASSWORD_LENGTH, PasteTooLargeError, WeakPasswordError, paddedSize, passwordLongEnough, seal } from './crypto';
import { clear, formatDate, h, svg } from './dom';
import { createEditor } from './editor';
import { icons } from './icons';
import { LANGUAGES, POPULAR, highlightBlocks, renderMarkdownFragment } from './render';

const KINDS: { id: ContentKind; label: string }[] = [
  { id: 'markdown', label: 'Markdown' },
  { id: 'code', label: 'Code' },
  { id: 'text', label: 'Text' },
];

function segmented<T extends string>(name: string, options: { id: T; label: string }[], initial: T, onChange: (v: T) => void) {
  const group = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': name });
  const buttons = options.map((o) =>
    h(
      'button',
      {
        type: 'button',
        role: 'radio',
        class: 'segment',
        'aria-checked': String(o.id === initial),
        tabindex: o.id === initial ? 0 : -1,
        'data-value': o.id,
        onclick: () => select(o.id, true),
      },
      o.label,
    ),
  );
  function select(v: T, notify: boolean, focus = false) {
    for (const b of buttons) {
      const on = b.dataset.value === v;
      b.setAttribute('aria-checked', String(on));
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
    }
    if (notify) onChange(v);
  }
  group.addEventListener('keydown', (e) => {
    if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) return;
    e.preventDefault();
    const idx = buttons.findIndex((b) => b.getAttribute('aria-checked') === 'true');
    const dir = e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 1;
    const next = options[(idx + dir + options.length) % options.length]!;
    select(next.id, true, true);
  });
  group.append(...buttons);
  return { el: group, select: (v: T) => select(v, false) };
}

export function renderComposer(main: HTMLElement) {
  let kind: ContentKind = 'markdown';
  let mdView: 'write' | 'preview' = 'write';
  let busy = false;

  /* ---------- Toolbar ---------- */
  const kindTabs = segmented('Paste type', KINDS, kind, (v) => {
    kind = v;
    syncMode();
  });

  const viewTabs = segmented(
    'Markdown view',
    [
      { id: 'write', label: 'Write' },
      { id: 'preview', label: 'Preview' },
    ],
    'write',
    (v) => {
      mdView = v;
      syncMode();
    },
  );

  const langSelect = h('select', { id: 'lang', class: 'select' });
  const popular = h('optgroup', { label: 'Common' });
  const all = h('optgroup', { label: 'All languages' });
  for (const id of POPULAR) {
    const l = LANGUAGES.find((x) => x.id === id);
    if (l) popular.append(h('option', { value: l.id }, l.name));
  }
  for (const l of LANGUAGES) all.append(h('option', { value: l.id }, l.name));
  langSelect.append(popular, all);
  langSelect.value = 'typescript';
  const langField = h('div', { class: 'inline-field' }, h('label', { for: 'lang' }, 'Language'), h('div', { class: 'select-wrap' }, langSelect, svg(icons.chevron, 'icon select-chevron')));

  const toolbar = h('div', { class: 'toolbar' }, kindTabs.el, h('div', { class: 'toolbar-end' }, viewTabs.el, langField));

  /* ---------- Editor + preview ---------- */
  const editor = createEditor({
    label: 'Paste content',
    placeholder: '',
    onInput: () => {
      updateMeter();
      clearError();
    },
    onSubmit: () => void submit(),
  });
  const preview = h('div', { class: 'preview markdown', tabindex: 0, 'aria-label': 'Markdown preview', hidden: true });
  const surface = h('div', { class: 'surface' }, editor.root, preview);

  /* ---------- Options ---------- */
  const expirySelect = h('select', { id: 'expiry', class: 'select' });
  for (const o of EXPIRY_OPTIONS) expirySelect.append(h('option', { value: o.id }, o.label));
  expirySelect.value = DEFAULT_EXPIRY;

  const burn = h('button', { type: 'button', role: 'switch', id: 'burn', class: 'switch', 'aria-checked': 'false', 'aria-labelledby': 'burn-label' }, h('span', { class: 'switch-thumb' }));
  burn.addEventListener('click', () => burn.setAttribute('aria-checked', String(burn.getAttribute('aria-checked') !== 'true')));

  const password = h('input', {
    id: 'password',
    class: 'input',
    type: 'password',
    autocomplete: 'off',
    'data-lpignore': 'true',
    'data-1p-ignore': 'true',
    'data-bwignore': 'true',
    placeholder: `Optional, ${MIN_PASSWORD_LENGTH}+ characters`,
    maxlength: 1024,
    'aria-describedby': 'password-note',
  });
  const reveal = h('button', { type: 'button', class: 'input-action', 'aria-label': 'Show password', 'aria-pressed': 'false' }, svg(icons.eye));
  reveal.addEventListener('click', () => {
    const show = password.type === 'password';
    password.type = show ? 'text' : 'password';
    reveal.setAttribute('aria-pressed', String(show));
    reveal.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });

  const options = h(
    'div',
    { class: 'options' },
    h('div', { class: 'option' }, svg(icons.clock), h('label', { for: 'expiry' }, 'Expires in'), h('div', { class: 'select-wrap' }, expirySelect, svg(icons.chevron, 'icon select-chevron'))),
    h('div', { class: 'option' }, svg(icons.once), h('span', { id: 'burn-label', class: 'option-label' }, 'Burn after reading'), burn),
    h(
      'div',
      { class: 'option option-grow' },
      svg(icons.key),
      h('label', { for: 'password' }, 'Password'),
      h('div', { class: 'input-wrap' }, password, reveal),
    ),
    h('p', { id: 'password-note', class: 'sr-only' }, `The key is always part of the link. A password (at least ${MIN_PASSWORD_LENGTH} characters) adds a second secret: share it separately.`),
  );

  /* ---------- Footer row ---------- */
  const meter = h('span', { class: 'meter', 'aria-live': 'polite' });
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const createBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Create paste');
  const footer = h(
    'div',
    { class: 'submit-row' },
    h('p', { class: 'assurance' }, svg(icons.shield), h('span', {}, 'Encrypted in your browser before it is sent. The server never sees the text or the key.')),
    h('div', { class: 'submit-end' }, meter, createBtn),
  );

  const form = h('form', { class: 'composer', 'aria-label': 'New paste', novalidate: true }, toolbar, surface, options, error, footer);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    void submit();
  });

  const resultSlot = h('div', { class: 'result-slot' });
  clear(main);
  main.append(h('h1', { class: 'sr-only' }, 'New paste'), form, resultSlot);

  /* ---------- Behaviour ---------- */
  const placeholders: Record<ContentKind, string> = {
    markdown: '# Write Markdown here\n\nTables, task lists, footnotes and fenced code blocks all work.',
    code: 'Paste your code here',
    text: 'Write or paste plain text',
  };

  function syncMode() {
    viewTabs.el.hidden = kind !== 'markdown';
    langField.hidden = kind !== 'code';
    editor.textarea.placeholder = placeholders[kind];
    editor.setWrap(kind !== 'code');
    const showPreview = kind === 'markdown' && mdView === 'preview';
    if (kind !== 'markdown') {
      mdView = 'write';
      viewTabs.select('write');
    }
    editor.root.hidden = showPreview;
    preview.hidden = !showPreview;
    if (showPreview) {
      const src = editor.value();
      preview.replaceChildren(src.trim() ? renderMarkdownFragment(src) : h('p', { class: 'muted' }, 'Nothing to preview yet.'));
      void highlightBlocks(preview);
    } else {
      editor.focus();
    }
  }

  // Size limit: 5 MB for everyone (the server confirms it).
  let maxBytes = MAX_PADDED_BYTES;
  void api
    .limits()
    .then((l) => {
      maxBytes = l.maxBytes;
      updateMeter();
    })
    .catch(() => undefined);

  const MB = 1024 * 1024;
  const fmtMB = (n: number) => (n < MB ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / MB).toFixed(1)} MB`);
  let meterTimer = 0;
  function updateMeter() {
    clearTimeout(meterTimer);
    meterTimer = window.setTimeout(() => {
      // Body bytes + ~64 bytes of header, then the padding bucket the server will see.
      const n = new TextEncoder().encode(editor.value()).length + 64;
      const padded = paddedSize(n);
      meter.textContent = padded > maxBytes * 0.5 ? `${fmtMB(n)} of ${fmtMB(maxBytes)}` : '';
      meter.classList.toggle('is-over', padded > maxBytes);
    }, 150);
  }

  function showError(msg: string) {
    error.textContent = msg;
    error.hidden = false;
  }
  function clearError() {
    error.hidden = true;
  }

  async function submit() {
    if (busy) return;
    const body = editor.value();
    if (!body.trim()) {
      showError('Write or paste something first.');
      editor.focus();
      return;
    }
    if (password.value && !passwordLongEnough(password.value)) {
      showError(`Use a password of at least ${MIN_PASSWORD_LENGTH} characters, or leave it empty.`);
      password.focus();
      return;
    }
    busy = true;
    createBtn.disabled = true;
    createBtn.textContent = password.value ? 'Encrypting…' : 'Creating…';
    clearError();
    try {
      const expiry = expirySelect.value as ExpiryId;
      const burnOn = burn.getAttribute('aria-checked') === 'true';
      const sealed = await seal({ kind, body, ...(kind === 'code' ? { lang: langSelect.value } : {}) }, password.value || undefined, undefined, maxBytes, { burn: burnOn, expiry });
      const res = await uploadPaste(
        {
          ciphertext: sealed.ciphertext,
          size: sealed.size,
          iv: sealed.iv,
          tokenHash: sealed.tokenHash,
          expiry,
          burn: burnOn,
          ...(sealed.salt ? { salt: sealed.salt, iterations: sealed.iterations } : {}),
        },
        (done, total) => {
          if (total > 1) createBtn.textContent = `Saving ${Math.min(done + 1, total)} of ${total}…`;
        },
      );
      // Everything after the # stays in the browser: the server never learns which paste a link points to.
      const url = `${location.origin}/p#${res.id}${sealed.fragmentKey ? '.' + sealed.fragmentKey : ''}`;
      showResult(url, res.expiresAt, burnOn, !!sealed.salt);
    } catch (e) {
      showError(e instanceof PasteTooLargeError || e instanceof WeakPasswordError || e instanceof ApiError ? e.message : 'Encryption failed in this browser. Try a current version of Chrome, Firefox, Safari or Edge.');
    } finally {
      busy = false;
      createBtn.disabled = false;
      createBtn.textContent = 'Create paste';
    }
  }

  function showResult(url: string, expiresAt: number, burnOn: boolean, hasPassword: boolean) {
    const link = h('input', { class: 'input link-input', readonly: true, value: url, 'aria-label': 'Paste link', id: 'paste-link' });
    const copy = copyButton(() => url, 'Copy link');
    const facts = h(
      'ul',
      { class: 'facts' },
      h('li', {}, svg(icons.clock), `Expires ${formatDate(expiresAt)}`),
      burnOn ? h('li', {}, svg(icons.once), 'Deleted after it is opened once. Opening it yourself uses up that view.') : null,
      hasPassword
        ? h('li', {}, svg(icons.key), 'Password protected. The link alone is not enough: send the password separately.')
        : h('li', {}, svg(icons.link), 'The key is in the link after the #. Anyone with the full link can read it.'),
    );
    const panel = h(
      'section',
      { class: 'result', 'aria-labelledby': 'result-title', tabindex: -1 },
      h('h2', { id: 'result-title' }, 'Your paste is ready'),
      h('div', { class: 'link-row' }, link, copy),
      facts,
      h(
        'div',
        { class: 'result-actions' },
        burnOn ? null : h('a', { class: 'btn btn-quiet', href: url }, svg(icons.eye), 'Open paste'),
        h('button', { type: 'button', class: 'btn btn-quiet', onclick: () => location.assign('/') }, svg(icons.plus), 'New paste'),
      ),
    );
    form.hidden = true;
    resultSlot.replaceChildren(panel);
    panel.focus();
    link.select();
  }

  syncMode();
  updateMeter();
}

export function copyButton(getText: () => string, label: string) {
  const text = h('span', {}, label);
  const btn = h('button', { type: 'button', class: 'btn btn-primary copy-btn' }, svg(icons.copy), text);
  btn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(getText());
      btn.classList.add('is-done');
      btn.replaceChildren(svg(icons.check), h('span', {}, 'Copied'));
      setTimeout(() => {
        btn.classList.remove('is-done');
        btn.replaceChildren(svg(icons.copy), text);
      }, 1800);
    } catch {
      btn.replaceChildren(svg(icons.copy), h('span', {}, 'Select and copy'));
    }
  });
  return btn;
}
