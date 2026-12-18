import {
  ID_PATTERN,
  MAX_CIPHERTEXT_CHARS,
  TOKEN_PATTERN,
  expirySeconds,
  validateCreate,
  type AdminListResponse,
  type CreatePasteResponse,
  type OpenPasteResponse,
  type PasteMeta,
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

const MAX_BODY_BYTES = MAX_CIPHERTEXT_CHARS + 4096;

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

async function readJson(req: Request): Promise<{ ok: true; value: unknown } | { ok: false; res: Response }> {
  const type = req.headers.get('content-type') ?? '';
  if (!type.toLowerCase().startsWith('application/json')) return { ok: false, res: err(415, 'Send JSON.') };
  const len = Number(req.headers.get('content-length') ?? '0');
  if (len > MAX_BODY_BYTES) return { ok: false, res: err(413, 'Paste is too large.') };
  const text = await req.text();
  if (text.length > MAX_BODY_BYTES) return { ok: false, res: err(413, 'Paste is too large.') };
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false, res: err(400, 'Malformed JSON.') };
  }
}

async function limited(store: Store, key: string, max: number, windowSeconds: number): Promise<Response | null> {
  const n = await store.hit(key, windowSeconds);
  return n > max ? err(429, 'Too many requests. Try again later.', { 'retry-after': String(windowSeconds) }) : null;
}

/* --------------------------------- Pastes --------------------------------- */

export async function createPaste(req: Request): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  const rl = await limited(store, `create:${clientKey(req)}`, 30, 600);
  if (rl) return rl;

  const body = await readJson(req);
  if (!body.ok) return body.res;
  const v = validateCreate(body.value);
  if (!v.ok) return err(400, v.error);

  const ttl = expirySeconds(v.value.expiry)!;
  const now = Date.now();
  const expiresAt = now + ttl * 1000;
  for (let attempt = 0; attempt < 3; attempt++) {
    const id = randomId(16);
    const created = await store.createPaste(
      id,
      {
        ciphertext: v.value.ciphertext,
        iv: v.value.iv,
        salt: v.value.salt,
        iterations: v.value.iterations,
        tokenHash: v.value.tokenHash,
        burn: v.value.burn,
        createdAt: now,
        expiresAt,
      },
      ttl,
    );
    if (created) return json(201, { id, expiresAt } satisfies CreatePasteResponse);
  }
  return err(500, 'Could not store the paste. Try again.');
}

export async function pasteMeta(req: Request, id: string): Promise<Response> {
  if (!ID_PATTERN.test(id)) return err(404, 'This paste does not exist, has expired, or was already read.');
  const store = getStore();
  const rl = await limited(store, `meta:${clientKey(req)}`, 120, 60);
  if (rl) return rl;
  const m = await store.getMeta(id);
  if (!m) return err(404, 'This paste does not exist, has expired, or was already read.');
  const out: PasteMeta = { hasPassword: !!m.salt, burn: m.burn, createdAt: m.createdAt, expiresAt: m.expiresAt };
  if (m.salt) {
    out.salt = m.salt;
    out.iterations = m.iterations;
  }
  return json(200, out);
}

export async function openPaste(req: Request, id: string): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  if (!ID_PATTERN.test(id)) return err(404, 'This paste does not exist, has expired, or was already read.');
  const store = getStore();
  const who = clientKey(req);
  // Overall opens per client, plus failed guesses per client per paste (successful re-reads don't count).
  const rl = await limited(store, `open:${who}`, 60, 600);
  if (rl) return rl;
  const failKey = `fail:${who}:${id}`;
  if ((await store.peek(failKey)) >= 10) return err(429, 'Too many wrong attempts. Try again in 15 minutes.', { 'retry-after': '900' });

  const body = await readJson(req);
  if (!body.ok) return body.res;
  const token = (body.value as { token?: unknown } | null)?.token;
  if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) return err(400, 'Invalid token.');

  const r = await store.openPaste(id, sha512Hex(Buffer.from(token, 'base64url')));
  if (r.status === 'not_found') return err(404, 'This paste does not exist, has expired, or was already read.');
  if (r.status === 'denied') {
    await store.hit(failKey, 900);
    return err(403, 'Wrong password or key.');
  }
  return json(200, { ciphertext: r.ciphertext, iv: r.iv, burned: r.burned } satisfies OpenPasteResponse);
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
  const rl = await limited(store, `login:${clientKey(req)}`, 5, 900);
  if (rl) return rl;

  const body = await readJson(req);
  if (!body.ok) return body.res;
  const password = (body.value as { password?: unknown } | null)?.password;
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
  const body: AdminListResponse = { count: pastes.length, totalBytes: pastes.reduce((s, p) => s + p.size, 0), pastes };
  return json(200, body);
}

export async function adminDelete(req: Request, id: string): Promise<Response> {
  if (!sameOrigin(req)) return err(403, 'Cross-origin request refused.');
  const store = getStore();
  if (!(await isAdmin(req, store))) return err(401, 'Sign in first.');
  if (!ID_PATTERN.test(id)) return err(400, 'Invalid paste ID.');
  const deleted = await store.deletePaste(id);
  return deleted ? json(200, { ok: true }) : err(404, 'No such paste.');
}

/* --------------------------------- Routing -------------------------------- */

type Handler = (req: Request, id: string) => Promise<Response>;
const routes: { method: string; pattern: RegExp; handler: Handler }[] = [
  { method: 'POST', pattern: /^\/api\/paste$/, handler: (r) => createPaste(r) },
  { method: 'GET', pattern: /^\/api\/paste\/([^/]+)\/meta$/, handler: pasteMeta },
  { method: 'POST', pattern: /^\/api\/paste\/([^/]+)\/open$/, handler: openPaste },
  { method: 'POST', pattern: /^\/api\/admin\/login$/, handler: (r) => adminLogin(r) },
  { method: 'POST', pattern: /^\/api\/admin\/logout$/, handler: (r) => adminLogout(r) },
  { method: 'GET', pattern: /^\/api\/admin\/session$/, handler: (r) => adminSession(r) },
  { method: 'GET', pattern: /^\/api\/admin\/pastes$/, handler: (r) => adminList(r) },
  { method: 'DELETE', pattern: /^\/api\/admin\/pastes\/([^/]+)$/, handler: adminDelete },
];

/** Dispatch by path. Used by the Vercel function entry points, the dev server and the tests. */
export async function route(req: Request): Promise<Response> {
  const path = new URL(req.url).pathname;
  let pathMatched = false;
  for (const r of routes) {
    const m = r.pattern.exec(path);
    if (!m) continue;
    pathMatched = true;
    if (r.method !== req.method) continue;
    try {
      return await r.handler(req, decodeURIComponent(m[1] ?? ''));
    } catch (e) {
      const msg = (e as Error).message;
      console.error('handler error', (e as Error).name);
      if (msg === 'Storage is not configured.') return err(503, 'Cinder storage is not set up yet.');
      return err(500, 'Something went wrong on our side.');
    }
  }
  return pathMatched ? err(405, 'Method not allowed.') : err(404, 'Not found.');
}
