import { beforeEach, describe, expect, it } from 'vitest';
import { route } from '../lib/handlers';
import { MemoryStore, setStoreForTests } from '../lib/store';
import { hashPassword, sha512Hex } from '../lib/security';
import { seal, unlock, keyFromFragment } from '../src/crypto';
import { EXPIRY_OPTIONS, MAX_CIPHERTEXT_CHARS } from '../shared/format';

const ORIGIN = 'https://cinder.test';
let store: MemoryStore;
let ipCounter = 0;

function req(method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
  const h: Record<string, string> = { host: 'cinder.test', 'x-real-ip': headers['x-real-ip'] ?? `10.0.0.${ipCounter}`, ...headers };
  if (method !== 'GET' && !('origin' in headers)) h.origin = ORIGIN;
  if (body !== undefined) h['content-type'] = 'application/json';
  return route(new Request(ORIGIN + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }));
}

async function createSealed(opts: { burn?: boolean; expiry?: string; password?: string } = {}) {
  const s = await seal({ kind: 'markdown', body: '# secret' }, opts.password, 210_000);
  const res = await req('POST', '/api/paste', {
    ciphertext: s.ciphertext,
    iv: s.iv,
    tokenHash: s.tokenHash,
    expiry: opts.expiry ?? '1d',
    burn: opts.burn ?? false,
    ...(s.salt ? { salt: s.salt, iterations: s.iterations } : {}),
  });
  return { s, res, id: ((await res.clone().json()) as { id: string }).id };
}

beforeEach(() => {
  store = new MemoryStore();
  setStoreForTests(store);
  ipCounter++;
});

describe('create', () => {
  it('stores only ciphertext and returns an unguessable 128-bit id', async () => {
    const { res, id } = await createSealed();
    expect(res.status).toBe(201);
    expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(res.headers.get('cache-control')).toContain('no-store');
  });

  it('accepts exactly the nine expiry choices, capped at six months', async () => {
    for (const o of EXPIRY_OPTIONS) {
      const { res } = await createSealed({ expiry: o.id });
      expect(res.status).toBe(201);
      const { expiresAt } = (await res.json()) as { expiresAt: number };
      expect(expiresAt - Date.now()).toBeLessThanOrEqual(180 * 86400 * 1000 + 1000);
    }
    for (const bad of ['7mo', '1y', 'never', '0', '', '10m']) {
      const { res } = await createSealed({ expiry: bad });
      expect(res.status).toBe(400);
    }
  });

  it('rejects oversize, malformed and extra-field bodies', async () => {
    const base = { ciphertext: 'A'.repeat(100), iv: 'A'.repeat(16), tokenHash: 'a'.repeat(128), expiry: '1d', burn: false };
    expect((await req('POST', '/api/paste', { ...base, ciphertext: 'A'.repeat(MAX_CIPHERTEXT_CHARS + 1) })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, ciphertext: 'A'.repeat(MAX_CIPHERTEXT_CHARS + 10_000) })).status).toBe(413);
    expect((await req('POST', '/api/paste', { ...base, extra: 1 })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, iv: 'short' })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, ciphertext: '<script>' })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, burn: 'yes' })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, salt: 'A'.repeat(22) })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, salt: 'A'.repeat(22), iterations: 1000 })).status).toBe(400);
    expect((await req('POST', '/api/paste', [1, 2])).status).toBe(400);
  });

  it('refuses cross-origin and missing-origin writes', async () => {
    const body = { ciphertext: 'A'.repeat(100), iv: 'A'.repeat(16), tokenHash: 'a'.repeat(128), expiry: '1d', burn: false };
    expect((await req('POST', '/api/paste', body, { origin: 'https://evil.example' })).status).toBe(403);
    const r = await route(new Request(ORIGIN + '/api/paste', { method: 'POST', headers: { host: 'cinder.test', 'content-type': 'application/json' }, body: JSON.stringify(body) }));
    expect(r.status).toBe(403);
  });

  it('rate limits creation per client', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 32; i++) statuses.push((await createSealed()).res.status);
    expect(statuses.slice(0, 30).every((s) => s === 201)).toBe(true);
    expect(statuses.at(-1)).toBe(429);
  });
});

describe('meta and open', () => {
  it('opens with the right token and refuses a wrong one without burning', async () => {
    const { s, id } = await createSealed({ burn: true });
    const meta = await req('GET', `/api/paste/${id}/meta`);
    expect(await meta.json()).toMatchObject({ hasPassword: false, burn: true });

    const wrong = await req('POST', `/api/paste/${id}/open`, { token: 'B'.repeat(43) });
    expect(wrong.status).toBe(403);
    expect(await wrong.text()).not.toContain('ciphertext');
    expect((await req('GET', `/api/paste/${id}/meta`)).status).toBe(200); // still there

    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    const ok = await req('POST', `/api/paste/${id}/open`, { token: u.token });
    expect(ok.status).toBe(200);
    const data = (await ok.json()) as { ciphertext: string; iv: string; burned: boolean };
    expect(data.burned).toBe(true);
    expect((await u.decrypt(data.ciphertext, data.iv)).body).toBe('# secret');

    // Burned: gone for everyone.
    expect((await req('GET', `/api/paste/${id}/meta`)).status).toBe(404);
    expect((await req('POST', `/api/paste/${id}/open`, { token: u.token })).status).toBe(404);
  });

  it('delivers a burn paste to only one of many concurrent readers', async () => {
    const { s, id } = await createSealed({ burn: true });
    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) => req('POST', `/api/paste/${id}/open`, { token: u.token }, { 'x-real-ip': `172.16.0.${i}` })),
    );
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.filter((r) => r.status === 404)).toHaveLength(7);
  });

  it('keeps non-burn pastes readable repeatedly (re-reads are not counted as guesses)', async () => {
    const { s, id } = await createSealed();
    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    for (let i = 0; i < 15; i++) expect((await req('POST', `/api/paste/${id}/open`, { token: u.token })).status).toBe(200);
  });

  it('exposes salt and iterations only for password pastes', async () => {
    const { id } = await createSealed({ password: 'pw' });
    const m = (await (await req('GET', `/api/paste/${id}/meta`)).json()) as Record<string, unknown>;
    expect(m.hasPassword).toBe(true);
    expect(m.salt).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(m.iterations).toBe(210_000);
    expect(m).not.toHaveProperty('ciphertext');
    expect(m).not.toHaveProperty('tokenHash');
  });

  it('rate limits guessing on one paste', async () => {
    const { id } = await createSealed({ password: 'pw' });
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) statuses.push((await req('POST', `/api/paste/${id}/open`, { token: 'C'.repeat(43) })).status);
    expect(statuses.slice(0, 10).every((s) => s === 403)).toBe(true);
    expect(statuses[10]).toBe(429);
  });

  it('expires pastes', async () => {
    const { id } = await createSealed({ expiry: '3h' });
    store.now = () => Date.now() + 3 * 3600 * 1000 + 1;
    expect((await req('GET', `/api/paste/${id}/meta`)).status).toBe(404);
  });

  it('404s on bad ids and rejects bad tokens', async () => {
    expect((await req('GET', '/api/paste/../../etc/meta')).status).toBe(404);
    expect((await req('GET', `/api/paste/${'x'.repeat(22)}/meta`)).status).toBe(404);
    const { id } = await createSealed();
    expect((await req('POST', `/api/paste/${id}/open`, { token: 123 })).status).toBe(400);
    expect((await req('POST', `/api/paste/${id}/open`, 'nope')).status).toBe(400);
  });
});

describe('admin', () => {
  const PASSWORD = 'test-admin-password-for-unit-tests';

  beforeEach(async () => {
    process.env.ADMIN_PASSWORD_HASH = await hashPassword(PASSWORD, 210_000);
  });

  async function login(password = PASSWORD, ip?: string) {
    return req('POST', '/api/admin/login', { password }, ip ? { 'x-real-ip': ip } : {});
  }

  it('logs in with the right password and sets a hardened session cookie', async () => {
    const res = await login();
    expect(res.status).toBe(200);
    const cookie = res.headers.get('set-cookie')!;
    expect(cookie).toMatch(/^__Host-cinder_admin=[A-Za-z0-9_-]{43};/);
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('Secure');
    expect(cookie).toContain('SameSite=Strict');
    expect(cookie).toContain('Path=/');
  });

  it('refuses a wrong password and rate limits after five tries', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await login('wrong', '192.168.9.9')).status);
    expect(statuses.slice(0, 5)).toEqual([401, 401, 401, 401, 401]);
    expect(statuses[5]).toBe(429);
  });

  it('refuses login when no hash is configured', async () => {
    delete process.env.ADMIN_PASSWORD_HASH;
    expect((await login()).status).toBe(401);
  });

  it('lists metadata only and deletes pastes; requires a session', async () => {
    const { id } = await createSealed({ burn: true });
    expect((await req('GET', '/api/admin/pastes')).status).toBe(401);
    expect((await req('DELETE', `/api/admin/pastes/${id}`)).status).toBe(401);

    const cookie = (await login()).headers.get('set-cookie')!.split(';')[0]!;
    const list = await req('GET', '/api/admin/pastes', undefined, { cookie });
    expect(list.status).toBe(200);
    const body = (await list.json()) as { count: number; pastes: Record<string, unknown>[] };
    expect(body.count).toBe(1);
    expect(body.pastes[0]).toMatchObject({ id, burn: true, hasPassword: false });
    expect(body.pastes[0]).not.toHaveProperty('ciphertext');
    expect(body.pastes[0]).not.toHaveProperty('tokenHash');

    expect((await req('DELETE', `/api/admin/pastes/${id}`, undefined, { cookie, origin: 'https://evil.example' })).status).toBe(403);
    expect((await req('DELETE', `/api/admin/pastes/${id}`, undefined, { cookie })).status).toBe(200);
    expect((await req('GET', `/api/paste/${id}/meta`)).status).toBe(404);
  });

  it('stores only a hash of the session token and invalidates it on logout and expiry', async () => {
    const cookie = (await login()).headers.get('set-cookie')!.split(';')[0]!;
    const token = cookie.split('=')[1]!;
    expect(await store.hasSession(sha512Hex(token))).toBe(true);
    expect(await store.hasSession(token)).toBe(false);

    expect((await req('POST', '/api/admin/logout', undefined, { cookie })).status).toBe(200);
    expect((await req('GET', '/api/admin/pastes', undefined, { cookie })).status).toBe(401);

    const cookie2 = (await login()).headers.get('set-cookie')!.split(';')[0]!;
    store.now = () => Date.now() + 3601 * 1000;
    expect((await req('GET', '/api/admin/pastes', undefined, { cookie: cookie2 })).status).toBe(401);
  });

  it('ignores forged cookies', async () => {
    expect((await req('GET', '/api/admin/pastes', undefined, { cookie: '__Host-cinder_admin=' + 'A'.repeat(43) })).status).toBe(401);
    expect((await req('GET', '/api/admin/session', undefined, { cookie: '__Host-cinder_admin=../../' })).status).toBe(200);
  });
});

describe('routing', () => {
  it('returns 404/405 for unknown paths and methods', async () => {
    expect((await req('GET', '/api/nope')).status).toBe(404);
    expect((await req('GET', '/api/paste')).status).toBe(405);
    expect((await req('PUT', '/api/admin/login', {})).status).toBe(405);
  });
});
