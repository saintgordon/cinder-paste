/**
 * Cinder's end-to-end encryption. Runs only in the browser (and in tests).
 *
 * - AES-256-GCM with a fresh 256-bit key and 96-bit IV per paste. There is no
 *   public-key step, so nothing here is exposed to Shor's algorithm; Grover's
 *   algorithm leaves AES-256 with ~128-bit security.
 * - No password: 32 random key bytes travel in the URL fragment, which
 *   browsers never send to the server.
 * - Password: key bytes = PBKDF2-HMAC-SHA512(password, 16-byte salt, 600k).
 * - HKDF-SHA512 splits the key bytes into an encryption key and an access
 *   token. The server stores only SHA-512(token), so it can check that a
 *   reader holds the key without ever learning it.
 * - Plaintext is a small header plus the raw UTF-8 body, length-prefixed and
 *   padded to a size bucket (powers of two up to 1 MB, then 256 KB steps) so
 *   the ciphertext reveals only a coarse size class.
 */

import { FORMAT_VERSION, MAX_PADDED_BYTES, PBKDF2_ITERATIONS, bucketSize, type ContentKind, type PastePlaintext } from '../shared/format';

export { bucketSize };

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const AAD = enc.encode('cinder/v1');

export function toB64url(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('Invalid encoding.');
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}

export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

async function sha512Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const d = new Uint8Array(await subtle.digest('SHA-512', bytes));
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}

/* --------------------------------- Padding -------------------------------- */

/** Padded size for a payload of `n` bytes (4-byte length prefix included). */
export function paddedSize(n: number): number {
  return bucketSize(n + 4);
}

export function pad(data: Uint8Array, maxPadded = MAX_PADDED_BYTES): Uint8Array<ArrayBuffer> {
  const total = data.length + 4;
  if (bucketSize(total) > maxPadded) throw new PasteTooLargeError(maxPadded);
  const out = new Uint8Array(bucketSize(total));
  new DataView(out.buffer).setUint32(0, data.length);
  out.set(data, 4);
  return out;
}

export function unpad(padded: Uint8Array): Uint8Array {
  if (padded.length < 4) throw new Error('Corrupt paste.');
  const len = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint32(0);
  if (len > padded.length - 4) throw new Error('Corrupt paste.');
  return padded.subarray(4, 4 + len);
}

export class PasteTooLargeError extends Error {
  constructor(public limit: number) {
    super(`This paste is too large. The limit is ${Math.round(limit / (1024 * 1024))} MB${limit < MAX_PADDED_BYTES ? ' (5 MB in Australia)' : ''}.`);
  }
}

/* -------------------------------- Envelope -------------------------------- */

/** v2 payload: [u32 header length][header JSON {v, kind, lang}][raw UTF-8 body]. No escaping, so size is exact. */
export function encodePayload(content: PastePlaintext): Uint8Array<ArrayBuffer> {
  const header = enc.encode(JSON.stringify({ v: FORMAT_VERSION, kind: content.kind, ...(content.lang ? { lang: content.lang } : {}) }));
  const body = enc.encode(content.body);
  const out = new Uint8Array(4 + header.length + body.length);
  new DataView(out.buffer).setUint32(0, header.length);
  out.set(header, 4);
  out.set(body, 4 + header.length);
  return out;
}

const KINDS: ContentKind[] = ['markdown', 'code', 'text'];

export function decodePayload(payload: Uint8Array): PastePlaintext {
  // v1 pastes were a single JSON object ({"v":1,...}).
  if (payload[0] === 0x7b) {
    const v1 = JSON.parse(dec.decode(payload)) as { v?: number; kind?: ContentKind; lang?: string; body?: unknown };
    if (v1.v !== 1 || typeof v1.body !== 'string' || !KINDS.includes(v1.kind as ContentKind)) throw new DecryptError();
    return { kind: v1.kind!, body: v1.body, ...(v1.lang ? { lang: v1.lang } : {}) };
  }
  if (payload.length < 4) throw new DecryptError();
  const hlen = new DataView(payload.buffer, payload.byteOffset, payload.byteLength).getUint32(0);
  if (hlen > 1024 || 4 + hlen > payload.length) throw new DecryptError();
  const header = JSON.parse(dec.decode(payload.subarray(4, 4 + hlen))) as { v?: number; kind?: ContentKind; lang?: unknown };
  if (header.v !== 2 || !KINDS.includes(header.kind as ContentKind)) throw new DecryptError();
  const out: PastePlaintext = { kind: header.kind!, body: dec.decode(payload.subarray(4 + hlen)) };
  if (typeof header.lang === 'string' && header.lang.length < 64) out.lang = header.lang;
  return out;
}

export class DecryptError extends Error {
  constructor() {
    super('This paste could not be decrypted. The link or password is wrong.');
  }
}

/* ------------------------------- Key handling ------------------------------ */

interface DerivedKeys {
  encKey: CryptoKey;
  token: string; // base64url, 32 bytes: sent to the server only when opening
}

async function splitKey(keyBytes: Uint8Array<ArrayBuffer>): Promise<DerivedKeys> {
  const ikm = await subtle.importKey('raw', keyBytes, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const salt = new Uint8Array(64);
  const encKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-512', salt, info: enc.encode('cinder/v1/encrypt') },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  const tokenBits = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-512', salt, info: enc.encode('cinder/v1/access') }, ikm, 256));
  return { encKey, token: toB64url(tokenBits) };
}

export async function passwordKeyBytes(password: string, salt: Uint8Array<ArrayBuffer>, iterations: number): Promise<Uint8Array<ArrayBuffer>> {
  const base = await subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt, iterations }, base, 256));
}

/* ------------------------------- Encrypt/decrypt --------------------------- */

export interface SealedPaste {
  ciphertext: string;
  /** Padded plaintext size, the only size the server learns. */
  size: number;
  iv: string;
  tokenHash: string;
  salt?: string;
  iterations?: number;
  /** URL-fragment key, only when no password is set. */
  fragmentKey?: string;
}

export async function seal(content: PastePlaintext, password?: string, iterations = PBKDF2_ITERATIONS, maxPadded = MAX_PADDED_BYTES): Promise<SealedPaste> {
  const padded = pad(encodePayload(content), maxPadded);
  let keyBytes: Uint8Array<ArrayBuffer>;
  const out: Partial<SealedPaste> = {};
  if (password) {
    const salt = randomBytes(16);
    keyBytes = await passwordKeyBytes(password, salt, iterations);
    out.salt = toB64url(salt);
    out.iterations = iterations;
  } else {
    keyBytes = randomBytes(32);
    out.fragmentKey = toB64url(keyBytes);
  }
  const { encKey, token } = await splitKey(keyBytes);
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, encKey, padded));
  return {
    ...out,
    ciphertext: toB64url(ct),
    size: padded.length,
    iv: toB64url(iv),
    tokenHash: await sha512Hex(fromB64url(token)),
  };
}

/** Derive what a reader needs: the token to present and a function that decrypts. */
export async function unlock(keyBytes: Uint8Array<ArrayBuffer>) {
  const { encKey, token } = await splitKey(keyBytes);
  return {
    token,
    async decrypt(ciphertext: string, iv: string): Promise<PastePlaintext> {
      let padded: Uint8Array;
      try {
        padded = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: fromB64url(iv), additionalData: AAD }, encKey, fromB64url(ciphertext)));
      } catch {
        throw new DecryptError();
      }
      try {
        return decodePayload(unpad(padded));
      } catch {
        throw new DecryptError();
      }
    },
  };
}

export function keyFromFragment(fragment: string): Uint8Array<ArrayBuffer> | null {
  const k = fragment.replace(/^#/, '');
  if (!/^[A-Za-z0-9_-]{43}$/.test(k)) return null;
  const bytes = fromB64url(k);
  return bytes.length === 32 ? bytes : null;
}
