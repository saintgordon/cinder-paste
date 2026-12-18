import type { AdminPasteRow } from '../shared/format';
import { ID_PATTERN } from '../shared/format';
import { api, ApiError } from './api';
import { formatBytes, formatDate, formatRelative, h, svg } from './dom';
import { icons } from './icons';

export async function renderAdmin(main: HTMLElement) {
  main.replaceChildren(h('div', { class: 'state' }, h('p', { class: 'muted' }, 'Loading…')));
  let admin = false;
  try {
    admin = (await api.adminSession()).admin;
  } catch {
    /* fall through to the sign-in form */
  }
  if (admin) await dashboard(main);
  else signIn(main);
}

function signIn(main: HTMLElement) {
  const input = h('input', { id: 'admin-password', class: 'input', type: 'password', autocomplete: 'current-password', required: true, maxlength: 1024 });
  const btn = h('button', { type: 'submit', class: 'btn btn-primary' }, 'Sign in');
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const form = h(
    'form',
    { class: 'state unlock', 'aria-labelledby': 'state-title' },
    h('h1', { id: 'state-title' }, 'Admin'),
    h('p', {}, 'Sign in to see stored pastes and remove them. Paste contents stay encrypted; nobody here can read them.'),
    h('div', { class: 'unlock-row' }, h('label', { for: 'admin-password', class: 'sr-only' }, 'Admin password'), input, btn),
    error,
  );
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    btn.textContent = 'Signing in…';
    error.hidden = true;
    try {
      await api.adminLogin(input.value);
      await dashboard(main);
    } catch (err) {
      error.textContent = err instanceof ApiError ? err.message : 'Could not sign in.';
      error.hidden = false;
      btn.disabled = false;
      btn.textContent = 'Sign in';
      input.select();
    }
  });
  main.replaceChildren(form);
  input.focus();
}

async function dashboard(main: HTMLElement) {
  const summary = h('p', { class: 'admin-summary', 'aria-live': 'polite' });
  const tbody = h('tbody');
  const empty = h('p', { class: 'admin-empty', hidden: true }, 'No pastes are stored right now. New pastes show up here with their size and expiry, never their contents.');
  const flash = h('p', { class: 'admin-flash', role: 'status' });

  const byLink = h('input', { id: 'delete-link', class: 'input', placeholder: 'https://…/p/… or paste ID', autocomplete: 'off' });
  const byLinkForm = h(
    'form',
    { class: 'admin-delete' },
    h('label', { for: 'delete-link' }, 'Remove a paste by link'),
    h('div', { class: 'unlock-row' }, byLink, h('button', { type: 'submit', class: 'btn btn-danger' }, svg(icons.trash), 'Remove')),
  );
  byLinkForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = idFromLink(byLink.value);
    if (!id) {
      flash.textContent = 'That is not a Cinder link or paste ID.';
      return;
    }
    await remove(id);
    byLink.value = '';
  });

  const logout = h('button', { type: 'button', class: 'btn btn-quiet' }, svg(icons.out), 'Sign out');
  logout.addEventListener('click', async () => {
    await api.adminLogout().catch(() => undefined);
    signIn(main);
  });

  const table = h(
    'div',
    { class: 'table-wrap admin-table', tabindex: 0, role: 'region', 'aria-label': 'Stored pastes' },
    h(
      'table',
      {},
      h('thead', {}, h('tr', {}, ...['Paste', 'Created', 'Expires', 'Size', 'Protection', ''].map((t) => h('th', { scope: 'col' }, t)))),
      tbody,
    ),
  );

  main.replaceChildren(
    h(
      'section',
      { class: 'admin', 'aria-labelledby': 'admin-title' },
      h('div', { class: 'admin-head' }, h('div', {}, h('h1', { id: 'admin-title' }, 'Stored pastes'), summary), logout),
      byLinkForm,
      flash,
      table,
      empty,
    ),
  );

  async function remove(id: string) {
    try {
      await api.adminDelete(id);
      flash.textContent = `Removed paste ${id.slice(0, 8)}…`;
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return signIn(main);
      flash.textContent = err instanceof ApiError ? err.message : 'Could not remove that paste.';
    }
  }

  function row(p: AdminPasteRow) {
    const del = h('button', { type: 'button', class: 'btn btn-quiet btn-small', 'aria-label': `Remove paste ${p.id}` }, svg(icons.trash), 'Remove');
    let armed = false;
    del.addEventListener('click', () => {
      if (!armed) {
        armed = true;
        del.classList.add('is-armed');
        del.lastChild!.textContent = 'Confirm';
        setTimeout(() => {
          armed = false;
          del.classList.remove('is-armed');
          del.lastChild!.textContent = 'Remove';
        }, 4000);
        return;
      }
      void remove(p.id);
    });
    const protection = [p.hasPassword ? 'Password' : 'Link key', p.burn ? 'Burn' : null].filter(Boolean).join(' · ');
    const expires = `in ${formatRelative(p.expiresAt - Date.now())}`;
    return h(
      'tr',
      {},
      h('td', { class: 'mono' }, p.id),
      h('td', { class: 'col-wide' }, formatDate(p.createdAt)),
      h('td', { class: 'col-wide', title: formatDate(p.expiresAt) }, expires),
      h('td', { class: 'col-wide num' }, formatBytes(p.size)),
      h('td', { class: 'col-wide' }, protection),
      h('td', { class: 'meta' }, ...[`Expires ${expires}`, formatBytes(p.size), protection].flatMap((t, i) => [i ? ' · ' : '', h('span', { class: 'nowrap' }, t)])),
      h('td', { class: 'row-end' }, del),
    );
  }

  async function load() {
    try {
      const data = await api.adminList();
      summary.textContent = `${data.count} ${data.count === 1 ? 'paste' : 'pastes'} · ${formatBytes(data.totalBytes)} of ${formatBytes(data.capacityBytes)} storage used`;
      tbody.replaceChildren(...data.pastes.map(row));
      table.hidden = data.count === 0;
      empty.hidden = data.count !== 0;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return signIn(main);
      flash.textContent = 'Could not load pastes.';
    }
  }

  await load();
}

/** Accepts a bare ID, a /p#<id>.<key> link, a /p#<id> password link, or an older /p/<id>#<key> link. */
export function idFromLink(input: string): string | null {
  const v = input.trim();
  if (ID_PATTERN.test(v)) return v;
  const hash = /#([A-Za-z0-9_-]{22})(?:\.[A-Za-z0-9_-]*)?$/.exec(v);
  if (hash && !/\/p\/[A-Za-z0-9_-]{22}#/.test(v)) return hash[1]!;
  const legacy = /\/p\/([A-Za-z0-9_-]{22})(?:[#?].*)?$/.exec(v);
  return legacy ? legacy[1]! : null;
}
