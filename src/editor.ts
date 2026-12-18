import { h } from './dom';

export interface Editor {
  root: HTMLElement;
  textarea: HTMLTextAreaElement;
  setWrap(wrap: boolean): void;
  value(): string;
  focus(): void;
}

/** A textarea with a line-number gutter. Tab indents; Esc then Tab leaves the editor. */
export function createEditor(opts: { label: string; placeholder: string; onInput: () => void; onSubmit: () => void }): Editor {
  const gutter = h('div', { class: 'gutter', 'aria-hidden': 'true' });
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
  const root = h('div', { class: 'editor' }, gutter, textarea, hint);

  let lastCount = 0;
  const renderGutter = () => {
    const count = textarea.value.split('\n').length;
    if (count === lastCount) return;
    lastCount = count;
    const nums: string[] = [];
    for (let i = 1; i <= count; i++) nums.push(String(i));
    gutter.textContent = nums.join('\n');
    root.style.setProperty('--gutter-digits', String(Math.max(2, String(count).length)));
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
    renderGutter();
    opts.onInput();
  });
  textarea.addEventListener('scroll', () => {
    gutter.scrollTop = textarea.scrollTop;
  });
  renderGutter();

  return {
    root,
    textarea,
    setWrap(wrap) {
      textarea.setAttribute('wrap', wrap ? 'soft' : 'off');
      root.classList.toggle('is-wrapped', wrap);
    },
    value: () => textarea.value,
    focus: () => textarea.focus(),
  };
}
