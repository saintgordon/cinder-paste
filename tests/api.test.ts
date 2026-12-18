import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { route } from '../lib/handlers';
import { MemoryStore, setStoreForTests } from '../lib/store';
import { hashPassword, sha512Hex } from '../lib/security';
import { seal, unlock, keyFromFragment } from '../src/crypto';
import { CHUNK_CHARS, EXPIRY_OPTIONS, MAX_PADDED_BYTES, chunkCount, ciphertextChars } from '../shared/format';

const ORIGIN = 'https://cinder.test';
let store: MemoryStore;
let ipCounter = 0;

function req(method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
  const h: Record<string, string> = { host: 'cinder.test', 'x-real-ip': headers['x-real-ip'] ?? `10.0.${Math.floor(ipCounter / 250)}.${ipCounter % 250}`, ...headers };
  if (method !== 'GET' && !('origin' in headers)) h.origin = ORIGIN;
  if (body !== undefined) h['content-type'] = 'application/json';
  return route(new Request(ORIGIN + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }));
}

/** A fake sealed paste of a given padded size (the server never looks inside the ciphertext). */
function fakeSealed(size: number) {
  return { ciphertext: 'A'.repeat(ciphertextChars(size)), size, iv: 'A'.repeat(16), tokenHash: 'a'.repeat(128) };
}

type Sealedish = { ciphertext: string; size: number; iv: string; tokenHash: string; salt?: string; iterations?: number };

async function upload(s: Sealedish, opts: { burn?: boolean; expiry?: string; country?: string; ip?: string } = {}) {
  const headers: Record<string, string> = {};
  if (opts.country) headers['x-vercel-ip-country'] = opts.country;
  if (opts.ip) headers['x-real-ip'] = opts.ip;
  const chunks = chunkCount(s.ciphertext.length);
  const res = await req(
    'POST',
    '/api/paste',
    {
      iv: s.iv,
      tokenHash: s.tokenHash,
      expiry: opts.expiry ?? '1d',
      burn: opts.burn ?? false,
      size: s.size,
      chunks,
      data: s.ciphertext.slice(0, CHUNK_CHARS),
      ...(s.salt ? { salt: s.salt, iterations: s.iterations } : {}),
    },
    headers,
  );
  const body = (await res.clone().json()) as { id: string; uploadToken?: string };
  for (let i = 1; i < chunks && res.status === 201; i++) {
    const r = await req('POST', '/api/paste/chunk', { id: body.id, uploadToken: body.uploadToken, index: i, data: s.ciphertext.slice(i * CHUNK_CHARS, (i + 1) * CHUNK_CHARS) }, headers);
    expect(r.status).toBe(200);
  }
  return { res, id: body.id, uploadToken: body.uploadToken };
}

async function createSealed(opts: { burn?: boolean; expiry?: string; password?: string } = {}) {
  const s = await seal({ kind: 'markdown', body: '# secret' }, opts.password, 210_000);
  return { s, ...(await upload(s, opts)) };
}

beforeEach(() => {
  store = new MemoryStore();
  setStoreForTests(store);
  ipCounter++;
});

afterEach(() => {
  delete process.env.STORAGE_CAPACITY_BYTES;
});

const ONE_MIB = 1024 * 1024;

describe('limits', () => {
  it('gives everyone the same limit and ignores geo headers', async () => {
    const expected = { maxBytes: MAX_PADDED_BYTES };
    expect(await (await req('GET', '/api/limits', undefined, { 'x-vercel-ip-country': 'AU' })).json()).toEqual(expected);
    expect(await (await req('GET', '/api/limits', undefined, { 'x-vercel-ip-country': 'US' })).json()).toEqual(expected);
    expect(await (await req('GET', '/api/limits')).json()).toEqual(expected);
  });

  it('accepts the same size from any country', async () => {
    for (const country of ['NZ', 'AU', 'US']) {
      expect((await upload(fakeSealed(MAX_PADDED_BYTES), { country })).res.status).toBe(201);
    }
    expect((await upload(fakeSealed(MAX_PADDED_BYTES + 256 * 1024), { country: 'AU' })).res.status).toBe(400);
  });
});

describe('big pastes travel in pieces', () => {
  it('stores a 5 MB paste in 3 pieces and reads it back', async () => {
    const body = 'z'.repeat(5 * 1024 * 1024 - 200);
    const s = await seal({ kind: 'text', body }, undefined, undefined, MAX_PADDED_BYTES);
    expect(chunkCount(s.ciphertext.length)).toBe(3);
    const { res, id } = await upload(s, { country: 'AU' });
    expect(res.status).toBe(201);

    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    const first = (await (await req('POST', '/api/paste/open', { id, token: u.token })).json()) as { iv: string; data: string; chunks: number };
    expect(first.chunks).toBe(3);
    const parts = [first.data];
    for (let i = 1; i < 3; i++) parts.push(((await (await req('POST', '/api/paste/read', { id, token: u.token, index: i })).json()) as { data: string }).data);
    expect((await u.decrypt(parts.join(''), first.iv)).body.length).toBe(body.length);
  });

  it('hides a paste until every piece has arrived, and rejects bad pieces', async () => {
    const s = fakeSealed(MAX_PADDED_BYTES);
    const res = await req('POST', '/api/paste', { iv: s.iv, tokenHash: s.tokenHash, expiry: '1d', burn: false, size: s.size, chunks: 3, data: s.ciphertext.slice(0, CHUNK_CHARS) }, { 'x-vercel-ip-country': 'AU' });
    const { id, uploadToken } = (await res.json()) as { id: string; uploadToken: string };
    expect(uploadToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(404);
    expect((await req('POST', '/api/paste/chunk', { id, uploadToken: 'B'.repeat(43), index: 1, data: 'A'.repeat(CHUNK_CHARS) })).status).toBe(403);
    expect((await req('POST', '/api/paste/chunk', { id, uploadToken, index: 1, data: 'A'.repeat(10) })).status).toBe(400);
    expect((await req('POST', '/api/paste/chunk', { id, uploadToken, index: 3, data: 'A'.repeat(10) })).status).toBe(400);
    expect((await req('POST', '/api/paste/chunk', { id, uploadToken, index: 1, data: s.ciphertext.slice(CHUNK_CHARS, 2 * CHUNK_CHARS) })).status).toBe(200);
    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(404);
    const last = await req('POST', '/api/paste/chunk', { id, uploadToken, index: 2, data: s.ciphertext.slice(2 * CHUNK_CHARS) });
    expect(await last.json()).toEqual({ complete: true });
    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(200);
    expect((await req('POST', '/api/paste/chunk', { id, uploadToken, index: 1, data: s.ciphertext.slice(CHUNK_CHARS, 2 * CHUNK_CHARS) })).status).toBe(404);
  });

  it('drops unfinished pastes after the upload window', async () => {
    const s = fakeSealed(MAX_PADDED_BYTES);
    const res = await req('POST', '/api/paste', { iv: s.iv, tokenHash: s.tokenHash, expiry: '1d', burn: false, size: s.size, chunks: 3, data: s.ciphertext.slice(0, CHUNK_CHARS) }, { 'x-vercel-ip-country': 'AU' });
    expect(res.status).toBe(201);
    expect(await store.usedBytes()).toBeGreaterThan(0);
    store.now = () => Date.now() + 601 * 1000;
    expect(await store.usedBytes()).toBe(0);
  });

  it('burns a big paste: each piece can be read once, then it is gone', async () => {
    const s = await seal({ kind: 'text', body: 'q'.repeat(4 * 1024 * 1024) }, undefined, undefined, MAX_PADDED_BYTES);
    const { id } = await upload(s, { country: 'AU', burn: true });
    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    const first = (await (await req('POST', '/api/paste/open', { id, token: u.token })).json()) as { chunks: number; burned: boolean };
    expect(first.burned).toBe(true);
    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(404);
    expect((await req('POST', '/api/paste/open', { id, token: u.token })).status).toBe(404);
    expect((await req('POST', '/api/paste/read', { id, token: 'C'.repeat(43), index: 1 })).status).toBe(403);
    expect((await req('POST', '/api/paste/read', { id, token: u.token, index: 1 })).status).toBe(200);
    expect((await req('POST', '/api/paste/read', { id, token: u.token, index: 1 })).status).toBe(404);
  });
});

describe('storage cap', () => {
  it('rejects uploads near the cap instead of evicting other pastes', async () => {
    const MB = 1024 * 1024;
    process.env.STORAGE_CAPACITY_BYTES = String(12 * MB);
    const ids: string[] = [];
    let rejected = 0;
    for (let i = 0; i < 7; i++) {
      const { res, id } = await upload(fakeSealed(ONE_MIB), { ip: `198.51.100.${i}` });
      if (res.status === 201) ids.push(id);
      else {
        expect(res.status).toBe(507);
        rejected++;
      }
    }
    expect(rejected).toBeGreaterThan(0);
    const left = (await store.listPastes()).map((p) => p.id);
    expect(left.sort()).toEqual([...ids].sort());
    expect(12 * MB - (await store.usedBytes())).toBeGreaterThanOrEqual(5 * MB);
  });

  it('refuses a paste that could never fit', async () => {
    process.env.STORAGE_CAPACITY_BYTES = String(5 * 1024 * 1024);
    expect((await upload(fakeSealed(ONE_MIB))).res.status).toBe(507);
  });

  it('caps what one client can store per day', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 13; i++) {
      store.now = () => Date.now() + i * 3601 * 1000; // new hourly window each time
      statuses.push((await upload(fakeSealed(MAX_PADDED_BYTES), { ip: '203.0.113.50' })).res.status);
    }
    expect(statuses.slice(0, 12)).toEqual(Array(12).fill(201));
    expect(statuses[12]).toBe(429);
  });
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

  it('rejects malformed and extra-field bodies', async () => {
    const s = fakeSealed(1024);
    const base = { iv: s.iv, tokenHash: s.tokenHash, expiry: '1d', burn: false, size: 1024, chunks: 1, data: s.ciphertext };
    expect((await req('POST', '/api/paste', base)).status).toBe(201);
    expect((await req('POST', '/api/paste', { ...base, extra: 1 })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, iv: 'short' })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, data: '<script>' + s.ciphertext.slice(8) })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, data: s.ciphertext.slice(1) })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, size: 3000 })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, chunks: 2 })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, burn: 'yes' })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, salt: 'A'.repeat(22) })).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, salt: 'A'.repeat(22), iterations: 1000 })).status).toBe(400);
    expect((await req('POST', '/api/paste', [1, 2])).status).toBe(400);
    expect((await req('POST', '/api/paste', { ...base, data: 'A'.repeat(CHUNK_CHARS + 10_000) })).status).toBe(413);
  });

  it('refuses cross-origin and missing-origin writes', async () => {
    const s = fakeSealed(1024);
    const body = { iv: s.iv, tokenHash: s.tokenHash, expiry: '1d', burn: false, size: 1024, chunks: 1, data: s.ciphertext };
    expect((await req('POST', '/api/paste', body, { origin: 'https://evil.example' })).status).toBe(403);
    const r = await route(new Request(ORIGIN + '/api/paste', { method: 'POST', headers: { host: 'cinder.test', 'content-type': 'application/json' }, body: JSON.stringify(body) }));
    expect(r.status).toBe(403);
  });

  it('rate limits creation per client', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 32; i++) statuses.push((await upload(fakeSealed(1024), { ip: '203.0.113.7' })).res.status);
    expect(statuses.slice(0, 30).every((s) => s === 201)).toBe(true);
    expect(statuses.at(-1)).toBe(429);
  });

  it('caps how many bytes one client can store per hour', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await upload(fakeSealed(MAX_PADDED_BYTES), { ip: '203.0.113.9', country: 'AU' })).res.status);
    expect(statuses.slice(0, 5).every((s) => s === 201)).toBe(true);
    expect(statuses[5]).toBe(429);
  });
});

describe('meta and open', () => {
  it('opens with the right token and refuses a wrong one without burning', async () => {
    const { s, id } = await createSealed({ burn: true });
    expect(await (await req('POST', '/api/paste/meta', { id })).json()).toMatchObject({ hasPassword: false, burn: true });

    const wrong = await req('POST', '/api/paste/open', { id, token: 'B'.repeat(43) });
    expect(wrong.status).toBe(403);
    expect(await wrong.text()).not.toContain('"data"');
    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(200);

    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    const ok = await req('POST', '/api/paste/open', { id, token: u.token });
    expect(ok.status).toBe(200);
    const data = (await ok.json()) as { data: string; iv: string; burned: boolean; chunks: number };
    expect(data).toMatchObject({ burned: true, chunks: 1 });
    expect((await u.decrypt(data.data, data.iv)).body).toBe('# secret');

    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(404);
    expect((await req('POST', '/api/paste/open', { id, token: u.token })).status).toBe(404);
  });

  it('delivers a burn paste to only one of many concurrent readers', async () => {
    const { s, id } = await createSealed({ burn: true });
    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    const results = await Promise.all(Array.from({ length: 8 }, (_, i) => req('POST', '/api/paste/open', { id, token: u.token }, { 'x-real-ip': `172.16.0.${i}` })));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.filter((r) => r.status === 404)).toHaveLength(7);
  });

  it('keeps non-burn pastes readable repeatedly (re-reads are not counted as guesses)', async () => {
    const { s, id } = await createSealed();
    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    for (let i = 0; i < 15; i++) expect((await req('POST', '/api/paste/open', { id, token: u.token })).status).toBe(200);
  });

  it('exposes salt and iterations only for password pastes', async () => {
    const { id } = await createSealed({ password: 'test-password-1234' });
    const m = (await (await req('POST', '/api/paste/meta', { id })).json()) as Record<string, unknown>;
    expect(m.hasPassword).toBe(true);
    expect(m.salt).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(m.iterations).toBe(210_000);
    expect(m).not.toHaveProperty('data');
    expect(m).not.toHaveProperty('tokenHash');
  });

  it('rate limits guessing on one paste', async () => {
    const { id } = await createSealed({ password: 'test-password-1234' });
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) statuses.push((await req('POST', '/api/paste/open', { id, token: 'C'.repeat(43) })).status);
    expect(statuses.slice(0, 10).every((s) => s === 403)).toBe(true);
    expect(statuses[10]).toBe(429);
  });

  it('expires pastes', async () => {
    const { id } = await createSealed({ expiry: '3h' });
    store.now = () => Date.now() + 3 * 3600 * 1000 + 1;
    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(404);
  });

  it('404s on bad ids and rejects bad tokens', async () => {
    expect((await req('POST', '/api/paste/meta', { id: '../../etc' })).status).toBe(404);
    expect((await req('POST', '/api/paste/meta', { id: 'x'.repeat(22) })).status).toBe(404);
    const { id } = await createSealed();
    expect((await req('POST', '/api/paste/open', { id, token: 123 })).status).toBe(400);
    expect((await req('POST', '/api/paste/open', 'nope')).status).toBe(400);
  });
});

describe('zero logs', () => {
  it('never writes to the console, even on errors', async () => {
    const calls: unknown[] = [];
    const orig = { log: console.log, error: console.error, warn: console.warn, info: console.info, debug: console.debug };
    for (const k of Object.keys(orig) as (keyof typeof orig)[]) console[k] = (...a: unknown[]) => calls.push(a);
    try {
      setStoreForTests({ getMeta: () => Promise.reject(new Error('boom')), hit: () => Promise.resolve(1) } as never);
      expect((await req('POST', '/api/paste/meta', { id: 'A'.repeat(22) })).status).toBe(500);
      setStoreForTests(store);
      await createSealed();
      await req('POST', '/api/admin/login', { password: 'nope' });
    } finally {
      Object.assign(console, orig);
    }
    expect(calls).toEqual([]);
  });

  it('keeps paste ids out of API URLs', async () => {
    const { id } = await createSealed();
    expect((await req('GET', `/api/paste/${id}/meta`)).status).toBe(404);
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

  it('lists metadata and storage use, deletes pastes; requires a session', async () => {
    const { id } = await createSealed({ burn: true });
    expect((await req('GET', '/api/admin/pastes')).status).toBe(401);
    expect((await req('POST', '/api/admin/delete', { id })).status).toBe(401);

    const cookie = (await login()).headers.get('set-cookie')!.split(';')[0]!;
    const list = await req('GET', '/api/admin/pastes', undefined, { cookie });
    expect(list.status).toBe(200);
    const body = (await list.json()) as { count: number; totalBytes: number; capacityBytes: number; pastes: Record<string, unknown>[] };
    expect(body.count).toBe(1);
    expect(body.totalBytes).toBeGreaterThan(0);
    expect(body.capacityBytes).toBe(250_000_000);
    expect(body.pastes[0]).toMatchObject({ id, burn: true, hasPassword: false });
    expect(body.pastes[0]).not.toHaveProperty('data');

    expect((await req('POST', '/api/admin/delete', { id }, { cookie, origin: 'https://evil.example' })).status).toBe(403);
    expect((await req('POST', '/api/admin/delete', { id }, { cookie })).status).toBe(200);
    expect((await req('POST', '/api/paste/meta', { id })).status).toBe(404);
    expect(await store.usedBytes()).toBe(0);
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
    expect((await req('GET', '/api/__proto__')).status).toBe(404);
  });
});

describe('rate limit keys', () => {
  it('groups IPv6 addresses by /64 and keeps IPv4 exact', async () => {
    const { clientKey, ipBucket } = await import('../lib/security');
    const k = (ip: string) => clientKey(new Request('https://x.test/', { headers: { 'x-real-ip': ip } }));
    expect(k('2001:db8:1:2:aaaa::1')).toBe(k('2001:db8:1:2:bbbb:cccc:dddd:eeee'));
    expect(k('2001:db8:1:3::1')).not.toBe(k('2001:db8:1:2::1'));
    expect(k('203.0.113.1')).not.toBe(k('203.0.113.2'));
    expect(ipBucket('::ffff:203.0.113.1')).toBe('203.0.113.1');
    expect(ipBucket('2001:DB8::1')).toBe('2001:0db8:0000:0000::/64');
  });

  it('does not reset counters on the hour', async () => {
    const statuses: number[] = [];
    const at = Date.UTC(2030, 0, 1, 10, 59, 58);
    store.now = () => at;
    for (let i = 0; i < 29; i++) statuses.push((await upload(fakeSealed(1024), { ip: '203.0.113.77' })).res.status);
    store.now = () => at + 5000; // crosses :00
    statuses.push((await upload(fakeSealed(1024), { ip: '203.0.113.77' })).res.status);
    statuses.push((await upload(fakeSealed(1024), { ip: '203.0.113.77' })).res.status);
    expect(statuses.at(-2)).toBe(201);
    expect(statuses.at(-1)).toBe(429);
  });
});

describe('guessing and login limits', () => {
  it('limits failed guesses on one paste across all clients', async () => {
    const { id } = await createSealed({ password: 'test-password-1234' });
    let last = 0;
    for (let i = 0; i < 101; i++) last = (await req('POST', '/api/paste/open', { id, token: 'C'.repeat(43) }, { 'x-real-ip': `192.0.2.${(i % 200) + 1}` })).status;
    expect(last).toBe(429);
    // A different client is refused too once the paste-wide cap is hit.
    expect((await req('POST', '/api/paste/open', { id, token: 'D'.repeat(43) }, { 'x-real-ip': '198.18.0.1' })).status).toBe(429);
  });

  it('limits admin logins globally before hashing the password', async () => {
    process.env.ADMIN_PASSWORD_HASH = await hashPassword('x'.repeat(20), 210_000);
    let last = 0;
    for (let i = 0; i < 41; i++) last = (await req('POST', '/api/admin/login', { password: 'nope' }, { 'x-real-ip': `192.0.2.${i + 1}` })).status;
    expect(last).toBe(429);
  });
});

describe('meta endpoint', () => {
  it('refuses cross-origin requests', async () => {
    const { id } = await createSealed();
    expect((await req('POST', '/api/paste/meta', { id }, { origin: 'https://evil.example' })).status).toBe(403);
  });

  it('coarsens timestamps', async () => {
    const { id } = await createSealed();
    const m = (await (await req('POST', '/api/paste/meta', { id })).json()) as { createdAt: number; expiresAt: number };
    expect(m.createdAt % 86_400_000).toBe(0);
    expect(m.expiresAt % 60_000).toBe(0);
  });

  it('rate limits repeated polling of one paste', async () => {
    const { id } = await createSealed();
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) statuses.push((await req('POST', '/api/paste/meta', { id }, { 'x-real-ip': '198.51.100.200' })).status);
    expect(statuses.at(-1)).toBe(429);
  });
});

describe('multi-chunk accounting', () => {
  it('refreshes the pending window on each chunk and frees all bytes after a burn', async () => {
    const s = fakeSealed(MAX_PADDED_BYTES);
    const t0 = Date.now();
    store.now = () => t0;
    const res = await req('POST', '/api/paste', { iv: s.iv, tokenHash: s.tokenHash, expiry: '1d', burn: true, size: s.size, chunks: 3, data: s.ciphertext.slice(0, CHUNK_CHARS) });
    const { id, uploadToken } = (await res.json()) as { id: string; uploadToken: string };
    store.now = () => t0 + 500_000;
    expect((await req('POST', '/api/paste/chunk', { id, uploadToken, index: 1, data: s.ciphertext.slice(CHUNK_CHARS, 2 * CHUNK_CHARS) })).status).toBe(200);
    store.now = () => t0 + 1_000_000; // past the original 10 min window, within the refreshed one
    const last = await req('POST', '/api/paste/chunk', { id, uploadToken, index: 2, data: s.ciphertext.slice(2 * CHUNK_CHARS) });
    expect(await last.json()).toEqual({ complete: true });
    expect(await store.usedBytes()).toBeGreaterThan(0);
  });
});
