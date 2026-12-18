import { h } from './dom';

export interface Editor {
  root: HTMLElement;
  textarea: HTMLTextAreaElement;
  setWrap(wrap: boolean): void;
  value(): string;
  focus(): void;
}

/**
 * A textarea with a line-number gutter. Numbers follow logical lines; when
 * soft wrap is on, a hidden mirror measures each line's wrapped height so the
 * numbers stay aligned. Tab indents; Esc then Tab leaves the editor.
 */
export function createEditor(opts: { label: string; placeholder: string; onInput: () => void; onSubmit: () => void }): Editor {
  const gutter = h('div', { class: 'gutter', 'aria-hidden': 'true' });
  const mirror = h('div', { class: 'editor-mirror', 'aria-hidden': 'true' });
  const hint = h('p', { class: 'sr-only', id: 'editor-hint' }, 'Tab inserts spaces. Press Escape, then Tab, to move to the next control. Press Control or Command plus Enter to create the paste.');
  const textarea = h('textarea', {
    class: 'editor-input',
    spellcheck: 'false',
    autocapitalize: 'off',
    autocomplete: 'off',
    'aria-label': opts.label,
    'aria-describedby': 'editor-hint',
    placeholder: opts.placeholder,
    wrap: 'off',
  });
  const root = h('div', { class: 'editor' }, gutter, textarea, mirror, hint);

  let wrap = false;
  let rows: HTMLElement[] = [];
  let current = -1;
  /** Above this many lines, number lines as plain text and turn off soft wrap so huge pastes stay fast. */
  const BIG = 3000;
  let big = false;

  function syncRows() {
    const lines = textarea.value.split('\n');
    const isBig = lines.length > BIG;
    if (isBig) {
      if (!big) {
        rows = [];
        current = -1;
        gutter.replaceChildren();
        textarea.setAttribute('wrap', 'off');
        root.classList.remove('is-wrapped');
      }
      big = true;
      gutter.textContent = Array.from({ length: lines.length }, (_, i) => String(i + 1)).join('\n');
      root.style.setProperty('--gutter-digits', String(String(lines.length).length));
      gutter.scrollTop = textarea.scrollTop;
      return;
    }
    if (big) {
      big = false;
      gutter.textContent = '';
      textarea.setAttribute('wrap', wrap ? 'soft' : 'off');
      root.classList.toggle('is-wrapped', wrap);
    }
    while (rows.length < lines.length) {
      const r = h('div', { class: 'gutter-row' }, String(rows.length + 1));
      rows.push(r);
      gutter.append(r);
    }
    while (rows.length > lines.length) rows.pop()!.remove();
    root.style.setProperty('--gutter-digits', String(Math.max(2, String(lines.length).length)));

    if (wrap) {
      // Mirror the textarea's content box, one block per logical line, and copy each height.
      mirror.style.width = `${textarea.clientWidth}px`;
      mirror.replaceChildren(...lines.map((l) => h('div', {}, l || '​')));
      const blocks = mirror.children;
      for (let i = 0; i < rows.length; i++) rows[i]!.style.height = `${(blocks[i] as HTMLElement).offsetHeight}px`;
      mirror.replaceChildren();
    } else {
      for (const r of rows) r.style.height = '';
    }
    gutter.scrollTop = textarea.scrollTop;
    markCurrent();
  }

  function markCurrent() {
    if (big) return;
    const line = textarea.value.slice(0, textarea.selectionStart).split('\n').length - 1;
    if (line === current) return;
    rows[current]?.classList.remove('is-current');
    rows[line]?.classList.add('is-current');
    current = line;
  }

  let frame = 0;
  const schedule = () => {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(syncRows);
  };

  let escaped = false;
  textarea.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      opts.onSubmit();
      return;
    }
    if (e.key === 'Escape') {
      escaped = true;
      return;
    }
    if (e.key === 'Tab' && !escaped && !e.shiftKey && !e.altKey && !e.metaKey && !e.ctrlKey) {
      e.preventDefault();
      // execCommand keeps the native undo stack intact.
      if (!document.execCommand('insertText', false, '  ')) {
        const { selectionStart: s, selectionEnd: en, value } = textarea;
        textarea.value = value.slice(0, s) + '  ' + value.slice(en);
        textarea.selectionStart = textarea.selectionEnd = s + 2;
        textarea.dispatchEvent(new Event('input'));
      }
    }
    escaped = false;
  });
  textarea.addEventListener('input', () => {
    schedule();
    opts.onInput();
  });
  for (const ev of ['keyup', 'click', 'focus'] as const) textarea.addEventListener(ev, markCurrent);
  textarea.addEventListener('blur', () => {
    rows[current]?.classList.remove('is-current');
    current = -1;
  });
  textarea.addEventListener('scroll', () => {
    gutter.scrollTop = textarea.scrollTop;
  });
  new ResizeObserver(() => wrap && schedule()).observe(textarea);
  syncRows();
  rows[0]?.classList.remove('is-current');
  current = -1;

  return {
    root,
    textarea,
    setWrap(on) {
      wrap = on;
      if (!big) {
        textarea.setAttribute('wrap', on ? 'soft' : 'off');
        root.classList.toggle('is-wrapped', on);
      }
      schedule();
    },
    value: () => textarea.value,
    focus: () => textarea.focus(),
  };
}
