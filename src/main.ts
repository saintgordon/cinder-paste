import './styles.css';
import { renderAbout } from './about';
import { renderAdmin } from './admin';
import { renderComposer } from './composer';
import { h } from './dom';
import { renderViewer } from './viewer';

const main = document.getElementById('main')!;
const path = location.pathname.replace(/\/+$/, '') || '/';

const paste = /^\/p\/([A-Za-z0-9_-]{1,64})$/.exec(path);

if (path === '/') {
  document.title = 'Cinder · Encrypted pastes';
  renderComposer(main);
} else if (paste) {
  document.title = 'Cinder · Shared paste';
  void renderViewer(main, paste[1]!);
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
