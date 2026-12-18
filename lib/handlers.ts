/**
 * API handlers. Zero logs: nothing here writes to the console or anywhere
 * else, and paste IDs travel in request bodies (never URLs), so platform
 * request logs can't tell which paste a request was for.
 */
import {
  B64URL_PATTERN,
  CHUNK_CHARS,
  DEFAULT_STORAGE_CAPACITY,
  ID_PATTERN,
  PASTE_OVERHEAD_BYTES,
  STORAGE_HEADROOM,
  TOKEN_PATTERN,
  UPLOAD_BUDGET_BYTES,
  UPLOAD_BUDGET_WINDOW,
  ciphertextChars,
  expirySeconds,
  MAX_PADDED_BYTES,
  validateCreate,
  type AdminListResponse,
  type CreatePasteResponse,
  type LimitsResponse,
  type OpenPasteResponse,
  type PasteMeta,
  type ReadChunkResponse,
} from '../shared/format.js';
import { getStore, type Store } from './store.js';
import {
  DUMMY_HASH,
  SESSION_TTL,
  clientKey,
  randomId,
  readCookie,
  sameOrigin,
  sessionCookie,
  sessionCookieName,
  sha512Hex,
  verifyPassword,
} from './security.js';

const MAX_BODY_BYTES = CHUNK_CHARS + 8192;
/** Per-client byte quota per rolling day, so one actor can't fill the store cheaply. */
const DAY_BUDGET_BYTES = 60 * 1024 * 1024;
const DAY_BUDGET_WINDOW = 86400;
/** Failed-guess caps: per paste id across all callers, and global/per-client login attempts. */
const GLOBAL_GUESS_LIMIT = 100;
const GLOBAL_GUESS_WINDOW = 3600;
const LOGIN_GLOBAL_LIMIT = 40;
const LOGIN_WINDOW = 900;
/** Timestamps in /api/paste/meta are coarsened so they can't act as a precise fingerprint. */
const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const GONE = 'This paste does not exist, has expired, or was already read.';

const BASE_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store, max-age=0',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};

export function json(status: number, body: unknown, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { ...BASE_HEADERS, ...extra } });
}

const err = (status: number, error: string, extra?: Record<string, string>) => json(status, { error }, extra);

function capacity(): number {
  const c = Number(process.env.STORAGE_CAPACITY_BYTES);
  return Number.isFinite(c) && c > 0 ? c : DEFAULT_STORAGE_CAPACITY;
}

async function readJson(req: Request): Promise<{ ok: true; value: Record<string, unknown> } | { ok: false; res: Response }> {
  const type = req.headers.get('content-type') ?? '';
  if (!type.toLowerCase().startsWith('application/json')) return { ok: false, res: err(415, 'Send JSON.') };
  const len = Number(req.headers.get('content-length') ?? '0');
  if (len > MAX_BODY_BYTES) return { ok: false, res: err(413, 'Paste is too large.') };
  const text = await req.text();
  if (text.length > MAX_BODY_BYTES) return { ok: false, res: err(413, 'Paste is too large.') };
  try {
    const v = JSON.parse(text) as unknown;
    if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, res: err(400, 'Body must be a JSON object.') };
    return { ok: true, value: v as Record<string, unknown> };
  } catch {
    return { ok: false, res: err(400, 'Malformed JSON.') };
  }
}

async function limited(store: Store, key: string, max: number, windowSeconds: number): Promise<Response | null> {
  const n = await store.hit(key, windowSeconds);
  return n > max ? err(429, 'Too many requests. Try again later.', { 'retry-after': String(windowSeconds) }) : null;
}

function pasteId(body: Record<string, unknown>): string | null {
  return typeof body.id === 'string' && ID_PATTERN.test(body.id) ? body.id : null;
}

/* --------------------------------- Pastes --------------------------------- */

export async function limits(req: Request): Promise<Response> {
  // Same ceiling for everyone: no geo header is read, so limits can't reveal where an author is.
  // `inAustralia` is kept (always false) only so older clients keep parsing the response.
  void req;
  const body: LimitsResponse = { maxBytes: MAX_PADDED_BYTES, inAustralia: false };
  return json(200, body);
}

export async function createPaste(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  const who = clientKey(req);
  const rl = await limited(store, `create:${who}`, 30, 600);
  if (rl) return rl;

  const body = await readJson(req);
  if (!body.ok) return body.res;
  const v = validateCreate(body.value, MAX_PADDED_BYTES);
  if (!v.ok) return err(v.status ?? 400, v.error);

  const totalChars = ciphertextChars(v.value.size);
  const storedBytes = totalChars + PASTE_OVERHEAD_BYTES;
  const spent = await store.hit(`budget:${who}`, UPLOAD_BUDGET_WINDOW, v.value.size);
  if (spent > UPLOAD_BUDGET_BYTES) return err(429, 'Upload limit reached for now. Try again in an hour.', { 'retry-after': String(UPLOAD_BUDGET_WINDOW) });
  const spentToday = await store.hit(`budget-day:${who}`, DAY_BUDGET_WINDOW, v.value.size);
  if (spentToday > DAY_BUDGET_BYTES) return err(429, 'Daily upload limit reached. Try again tomorrow.', { 'retry-after': String(DAY_BUDGET_WINDOW) });

  const ttl = expirySeconds(v.value.expiry)!;
  const now = Date.now();
  const expiresAt = now + ttl * 1000;
  const uploadToken = v.value.chunks > 1 ? randomId(32) : undefined;
  for (let attempt = 0; attempt < 3; attempt++) {
    const id = randomId(16);
    const r = await store.createPaste(
      id,
      {
        iv: v.value.iv,
        salt: v.value.salt,
        iterations: v.value.iterations,
        tokenHash: v.value.tokenHash,
        burn: v.value.burn,
        createdAt: now,
        expiresAt,
        ttlSeconds: ttl,
        chunks: v.value.chunks,
        firstChunk: v.value.data,
        totalChars,
        storedBytes,
        uploadTokenHash: uploadToken ? sha512Hex(uploadToken) : undefined,
      },
      { capacity: capacity(), headroom: STORAGE_HEADROOM },
    );
    if (r.status === 'too_big') return err(507, 'Cinder is out of space for a paste this size.');
    if (r.status === 'created') {
      const res: CreatePasteResponse = { id, expiresAt };
      if (uploadToken) res.uploadToken = uploadToken;
      return json(201, res);
    }
  }
  return err(500, 'Could not store the paste. Try again.');
}

export async function uploadChunk(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  const rl = await limited(store, `chunk:${clientKey(req)}`, 60, 600);
  if (rl) return rl;
  const body = await readJson(req);
  if (!body.ok) return body.res;
  const id = pasteId(body.value);
  const { uploadToken, index, data } = body.value;
  if (!id) return err(404, GONE);
  if (typeof uploadToken !== 'string' || !TOKEN_PATTERN.test(uploadToken)) return err(400, 'Invalid upload token.');
  if (typeof index !== 'number' || !Number.isInteger(index) || index < 1) return err(400, 'Invalid chunk index.');
  if (typeof data !== 'string' || data.length === 0 || data.length > CHUNK_CHARS || !B64URL_PATTERN.test(data)) return err(400, 'Invalid chunk.');
  const r = await store.putChunk(id, index, sha512Hex(uploadToken), data);
  if (r === 'not_found') return err(404, 'This upload has expired. Create the paste again.');
  if (r === 'denied') return err(403, 'Invalid upload token.');
  if (r === 'bad_chunk') return err(400, 'Invalid chunk index.');
  return json(200, { complete: r === 'complete' });
}

export async function pasteMeta(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  // Tight limits: meta is a read-state oracle (a burn paste that has been read answers 404).
  const rl = await limited(store, `meta:${clientKey(req)}`, 30, 60);
  if (rl) return rl;
  const body = await readJson(req);
  if (!body.ok) return body.res;
  const id = pasteId(body.value);
  if (!id) return err(404, GONE);
  const rlId = await limited(store, `metaid:${clientKey(req)}:${id}`, 10, 60);
  if (rlId) return rlId;
  const m = await store.getMeta(id);
  if (!m) return err(404, GONE);
  const out: PasteMeta = {
    hasPassword: !!m.salt,
    burn: m.burn,
    createdAt: Math.floor(m.createdAt / DAY_MS) * DAY_MS,
    expiresAt: Math.ceil(m.expiresAt / MINUTE_MS) * MINUTE_MS,
  };
  if (m.salt) {
    out.salt = m.salt;
    out.iterations = m.iterations;
  }
  return json(200, out);
}

async function guessGuard(store: Store, req: Request, id: string) {
  const who = clientKey(req);
  const rl = await limited(store, `open:${who}`, 120, 600);
  if (rl) return { res: rl, failKey: '' };
  const failKey = `fail:${who}:${id}`;
  if ((await store.peek(`failid:${id}`)) >= GLOBAL_GUESS_LIMIT) return { res: err(429, 'Too many wrong attempts. Try again later.', { 'retry-after': String(GLOBAL_GUESS_WINDOW) }), failKey };
  if ((await store.peek(failKey)) >= 10) return { res: err(429, 'Too many wrong attempts. Try again later.', { 'retry-after': '900' }), failKey };
  return { res: null, failKey };
}

export async function openPaste(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  const body = await readJson(req);
  if (!body.ok) return body.res;
  const id = pasteId(body.value);
  if (!id) return err(404, GONE);
  const { res, failKey } = await guessGuard(store, req, id);
  if (res) return res;
  const token = body.value.token;
  if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) return err(400, 'Invalid token.');

  const r = await store.openPaste(id, sha512Hex(Buffer.from(token, 'base64url')));
  if (r.status === 'not_found') return err(404, GONE);
  if (r.status === 'denied') {
    await store.hit(failKey, 900);
    await store.hit(`failid:${id}`, GLOBAL_GUESS_WINDOW);
    return err(403, 'Wrong password or key.');
  }
  return json(200, { iv: r.iv, data: r.data, chunks: r.chunks, burned: r.burned } satisfies OpenPasteResponse);
}

export async function readChunk(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  const body = await readJson(req);
  if (!body.ok) return body.res;
  const id = pasteId(body.value);
  if (!id) return err(404, GONE);
  const { res, failKey } = await guessGuard(store, req, id);
  if (res) return res;
  const { token, index } = body.value;
  if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) return err(400, 'Invalid token.');
  if (typeof index !== 'number' || !Number.isInteger(index) || index < 1) return err(400, 'Invalid chunk index.');
  const r = await store.readChunk(id, index, sha512Hex(Buffer.from(token, 'base64url')));
  if (r.status === 'not_found') return err(404, GONE);
  if (r.status === 'denied') {
    await store.hit(failKey, 900);
    await store.hit(`failid:${id}`, GLOBAL_GUESS_WINDOW);
    return err(403, 'Wrong password or key.');
  }
  return json(200, { data: r.data } satisfies ReadChunkResponse);
}

/* ---------------------------------- Admin --------------------------------- */

async function isAdmin(req: Request, store: Store): Promise<boolean> {
  const token = readCookie(req, sessionCookieName());
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return false;
  return store.hasSession(sha512Hex(token));
}

export async function adminLogin(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  // Cheap counter checks first; PBKDF2 only runs for callers that pass both.
  const rlGlobal = await limited(store, 'login:global', LOGIN_GLOBAL_LIMIT, LOGIN_WINDOW);
  if (rlGlobal) return rlGlobal;
  const rl = await limited(store, `login:${clientKey(req)}`, 5, LOGIN_WINDOW);
  if (rl) return rl;

  const body = await readJson(req);
  if (!body.ok) return body.res;
  const password = body.value.password;
  if (typeof password !== 'string' || password.length === 0 || password.length > 1024) return err(400, 'Enter the password.');

  const configured = process.env.ADMIN_PASSWORD_HASH;
  const ok = await verifyPassword(password, configured || DUMMY_HASH);
  if (!ok || !configured) return err(401, 'Wrong password.');

  const token = randomId(32);
  await store.setSession(sha512Hex(token), SESSION_TTL);
  return json(200, { ok: true }, { 'set-cookie': sessionCookie(token) });
}

export async function adminLogout(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const token = readCookie(req, sessionCookieName());
  if (token) await getStore().deleteSession(sha512Hex(token));
  return json(200, { ok: true }, { 'set-cookie': sessionCookie('', 0) });
}

export async function adminSession(req: Request): Promise<Response> {
  return json(200, { admin: await isAdmin(req, getStore()) });
}

export async function adminList(req: Request): Promise<Response> {
  const store = getStore();
  if (!(await isAdmin(req, store))) return err(401, 'Sign in first.');
  const pastes = await store.listPastes();
  const body: AdminListResponse = { count: pastes.length, totalBytes: await store.usedBytes(), capacityBytes: capacity(), pastes };
  return json(200, body);
}

export async function adminDelete(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  if (!(await isAdmin(req, store))) return err(401, 'Sign in first.');
  const body = await readJson(req);
  if (!body.ok) return body.res;
  const id = pasteId(body.value);
  if (!id) return err(400, 'Invalid paste ID.');
  const deleted = await store.deletePaste(id);
  return deleted ? json(200, { ok: true }) : err(404, 'No such paste.');
}

/* --------------------------------- Routing -------------------------------- */

type Handler = (req: Request) => Promise<Response>;
const routes: Record<string, { method: string; handler: Handler }> = {
  '/api/limits': { method: 'GET', handler: limits },
  '/api/paste': { method: 'POST', handler: createPaste },
  '/api/paste/chunk': { method: 'POST', handler: uploadChunk },
  '/api/paste/meta': { method: 'POST', handler: pasteMeta },
  '/api/paste/open': { method: 'POST', handler: openPaste },
  '/api/paste/read': { method: 'POST', handler: readChunk },
  '/api/admin/login': { method: 'POST', handler: adminLogin },
  '/api/admin/logout': { method: 'POST', handler: adminLogout },
  '/api/admin/session': { method: 'GET', handler: adminSession },
  '/api/admin/pastes': { method: 'GET', handler: adminList },
  '/api/admin/delete': { method: 'POST', handler: adminDelete },
};

/** Dispatch by path. Used by the Vercel function entry points, the dev server and the tests. */
export async function route(req: Request): Promise<Response> {
  const path = new URL(req.url).pathname.replace(/\/+$/, '');
  const r = Object.hasOwn(routes, path) ? routes[path] : undefined;
  if (!r) return err(404, 'Not found.');
  if (r.method !== req.method) return err(405, 'Method not allowed.');
  try {
    return await r.handler(req);
  } catch (e) {
    // Zero logs: report a generic error to the caller and record nothing.
    if ((e as Error)?.message === 'Storage is not configured.') return err(503, 'Cinder storage is not set up yet.');
    return err(500, 'Something went wrong on our side.');
  }
}
