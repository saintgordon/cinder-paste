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
 * Collapse an IP to the unit an attacker controls: the address for IPv4, the
 * /64 prefix for IPv6 (one subscriber usually owns a whole /64).
 */
export function ipBucket(raw: string): string {
  let ip = raw.trim().replace(/%.*$/, '');
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped) ip = mapped[1]!;
  if (!ip.includes(':')) return ip || 'unknown';
  let groups: string[];
  const dbl = ip.indexOf('::');
  if (dbl >= 0) {
    const head = ip.slice(0, dbl).split(':').filter(Boolean);
    const tail = ip.slice(dbl + 2).split(':').filter(Boolean);
    groups = [...head, ...Array<string>(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail];
  } else {
    groups = ip.split(':');
  }
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return ip;
  return groups.slice(0, 4).map((g) => g.padStart(4, '0').toLowerCase()).join(':') + '::/64';
}

/**
 * An opaque rate-limit key for the caller. The IP (IPv6 reduced to its /64)
 * is read in memory only and never stored or logged: it goes through an HMAC
 * with a server secret, so the key can't be reversed to an IP. The key is
 * stable (an hourly rotation would reset every counter at :00); each counter
 * instead carries its own TTL and disappears when its window ends.
 */
export function clientKey(req: Request): string {
  const fwd = req.headers.get('x-forwarded-for') ?? '';
  const ip = (req.headers.get('x-real-ip') ?? fwd.split(',')[0] ?? '').trim() || 'unknown';
  return createHmac('sha256', rlSecret()).update(ipBucket(ip)).digest('base64url').slice(0, 22);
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
