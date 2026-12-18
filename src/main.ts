import './styles.css';
import { renderAbout } from './about';
import { renderAdmin } from './admin';
import { renderComposer } from './composer';
import { h } from './dom';
import { renderViewer } from './viewer';

const main = document.getElementById('main')!;
const path = location.pathname.replace(/\/+$/, '') || '/';

// Links look like /p#<id>.<key> (or /p#<id> with a password), so the paste ID never reaches the server.
// Older /p/<id>#<key> links still open.
function pasteFromUrl(): { id: string; key: string | null } | null {
  const legacy = /^\/p\/([A-Za-z0-9_-]{22})$/.exec(path);
  if (legacy) return { id: legacy[1]!, key: location.hash.slice(1) || null };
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
  // A different key pasted into the same tab only changes the hash: start over.
  window.addEventListener('hashchange', () => location.reload());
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
