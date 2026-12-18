import './styles.css';
import { renderAbout } from './about';
import { renderAdmin } from './admin';
import { renderComposer } from './composer';
import { h } from './dom';
import { renderViewer } from './viewer';

const main = document.getElementById('main')!;
const path = location.pathname.replace(/\/+$/, '') || '/';

// Links look like /p#<id>.<key>, so the paste ID never reaches the server.
function pasteFromUrl(): { id: string; key: string | null } | null {
  if (path !== '/p') return null;
  const m = /^#([A-Za-z0-9_-]{22})(?:\.([A-Za-z0-9_-]{43}))?$/.exec(location.hash);
  return m ? { id: m[1]!, key: m[2] ?? null } : { id: '', key: null };
}
const paste = pasteFromUrl();

if (path === '/') {
  document.title = 'Cinder · Encrypted pastes';
  renderComposer(main);
} else if (paste) {
  document.title = 'Cinder · Shared paste';
  if (paste.id) void renderViewer(main, paste.id, paste.key);
  else
    main.replaceChildren(
      h('section', { class: 'state' }, h('h1', {}, 'This link is incomplete'), h('p', {}, 'Ask the sender for the full link, including everything after the #.'), h('a', { class: 'btn btn-quiet', href: '/' }, 'New paste')),
    );
  // A different paste link pasted into the same tab only changes the hash: start over.
  // In-page anchors (footnotes, headings, skip link) are handled below and never reload.
  const currentId = paste.id;
  window.addEventListener('hashchange', () => {
    const m = /^#([A-Za-z0-9_-]{22})(?:\.([A-Za-z0-9_-]{43}))?$/.exec(location.hash);
    if (m && (m[2] || m[1] !== currentId)) location.reload();
  });
  // Clicks on in-document #links scroll in place and leave location.hash (which holds the key) alone.
  document.addEventListener('click', (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = (e.target as Element | null)?.closest?.('a[href^="#"]');
    if (!a) return;
    e.preventDefault();
    let name = a.getAttribute('href')!.slice(1);
    try {
      name = decodeURIComponent(name);
    } catch {
      /* keep the raw name */
    }
    const target = name ? document.getElementById(name) : null;
    if (!target) return;
    target.scrollIntoView({ block: 'start' });
    if (!target.hasAttribute('tabindex') && !/^(A|BUTTON|INPUT|SELECT|TEXTAREA)$/.test(target.tagName)) target.setAttribute('tabindex', '-1');
    target.focus({ preventScroll: true });
  });
} else if (path === '/admin') {
  document.title = 'Cinder · Admin';
  void renderAdmin(main);
} else if (path === '/about') {
  document.title = 'Cinder · How it works';
  renderAbout(main);
} else {
  document.title = 'Cinder · Not found';
  main.replaceChildren(
    h('section', { class: 'state' }, h('h1', {}, 'Page not found'), h('p', {}, 'There is nothing at this address.'), h('a', { class: 'btn btn-quiet', href: '/' }, 'New paste')),
  );
}

for (const a of document.querySelectorAll<HTMLAnchorElement>('[data-nav]')) {
  if (a.getAttribute('href') === path) a.setAttribute('aria-current', 'page');
}
