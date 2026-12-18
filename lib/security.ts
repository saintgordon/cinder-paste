import { createHash, createHmac, pbkdf2, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const pbkdf2Async = promisify(pbkdf2);

export const sha512Hex = (s: string | Buffer) => createHash('sha512').update(s).digest('hex');

export function b64url(buf: Buffer) {
  return buf.toString('base64url');
}

export function randomId(bytes = 16) {
  return b64url(randomBytes(bytes));
}

/* ----------------------------- Admin password ----------------------------- */

/** Format: pbkdf2-sha512$<iterations>$<salt b64url>$<hash b64url> */
export async function hashPassword(password: string, iterations = 600_000): Promise<string> {
  const salt = randomBytes(16);
  const hash = await pbkdf2Async(password.normalize('NFKC'), salt, iterations, 64, 'sha512');
  return `pbkdf2-sha512$${iterations}$${b64url(salt)}$${b64url(hash)}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2-sha512') return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 210_000 || iterations > 10_000_000) return false;
  const salt = Buffer.from(parts[2]!, 'base64url');
  const expected = Buffer.from(parts[3]!, 'base64url');
  if (salt.length < 16 || expected.length !== 64) return false;
  const actual = await pbkdf2Async(password.normalize('NFKC'), salt, iterations, 64, 'sha512');
  return timingSafeEqual(actual, expected);
}

/** A fixed dummy hash so a missing or malformed config still costs the same time. */
export const DUMMY_HASH = 'pbkdf2-sha512$600000$AAAAAAAAAAAAAAAAAAAAAA$' + 'A'.repeat(86);

/* ------------------------------ Rate limiting ----------------------------- */

let fallbackSecret: string | null = null;
function rlSecret() {
  const s = process.env.RATE_LIMIT_SECRET;
  if (s && s.length >= 16) return s;
  fallbackSecret ??= randomBytes(32).toString('base64');
  return fallbackSecret;
}

/**
 * An opaque, short-lived rate-limit key for the caller. The IP is read from
 * the request in memory only and never stored or logged: it goes through an
 * HMAC whose key rotates every hour, so a key from one hour can't be linked
 * to the next, or reversed to an IP without the server secret. Counters that
 * use it expire within the hour.
 */
export function clientKey(req: Request, now = Date.now()): string {
  const fwd = req.headers.get('x-forwarded-for') ?? '';
  const ip = (req.headers.get('x-real-ip') ?? fwd.split(',')[0] ?? '').trim() || 'unknown';
  const hourKey = createHmac('sha256', rlSecret()).update(`hour:${Math.floor(now / 3_600_000)}`).digest();
  return createHmac('sha256', hourKey).update(ip).digest('base64url').slice(0, 22);
}

/** The caller's country from Vercel's edge (never stored). Only Vercel's own header is trusted in production. */
export function clientCountry(req: Request): string | null {
  const c = req.headers.get('x-vercel-ip-country');
  return c && /^[A-Za-z]{2}$/.test(c) ? c.toUpperCase() : null;
}

/* --------------------------------- Cookies -------------------------------- */

export const SESSION_TTL = 3600;

/** Local http dev cannot use __Host-/Secure cookies; production always does. */
const insecureDev = () => process.env.CINDER_INSECURE_DEV_COOKIES === '1' && process.env.VERCEL !== '1';
export const sessionCookieName = () => (insecureDev() ? 'cinder_admin' : '__Host-cinder_admin');

export function readCookie(req: Request, name: string): string | null {
  const header = req.headers.get('cookie');
  if (!header) return null;
  for (const part of header.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=') || null;
  }
  return null;
}

export function sessionCookie(token: string, maxAge = SESSION_TTL) {
  const secure = insecureDev() ? '' : '; Secure';
  return `${sessionCookieName()}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly${secure}; SameSite=Strict`;
}

/* ------------------------------ Origin check ------------------------------ */

/** State-changing requests must come from our own origin. */
export function sameOrigin(req: Request): boolean {
  const origin = req.headers.get('origin');
  const host = req.headers.get('x-forwarded-host') ?? req.headers.get('host');
  if (!origin || !host) return false;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}
