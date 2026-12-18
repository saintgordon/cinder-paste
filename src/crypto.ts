/**
 * Cinder's end-to-end encryption. Runs only in the browser (and in tests).
 *
 * - AES-256-GCM with a fresh 256-bit key and 96-bit IV per paste. There is no
 *   public-key step, so nothing here is exposed to Shor's algorithm; Grover's
 *   algorithm leaves AES-256 with ~128-bit security.
 * - No password: 32 random key bytes travel in the URL fragment, which
 *   browsers never send to the server.
 * - Password: the same random 256-bit URL key is still generated, and the
 *   key bytes are HKDF(URL key || PBKDF2-HMAC-SHA512(password, salt, 600k)).
 *   A stolen database alone cannot be used to guess the password offline.
 *   Older password pastes (PBKDF2 output only, no URL key) still open.
 * - The AES-GCM additional data binds the burn flag and expiry choice
 *   ("cinder/v2|burn=0|exp=1d"); older pastes use "cinder/v1".
 * - HKDF-SHA512 splits the key bytes into an encryption key and an access
 *   token. The server stores only SHA-512(token), so it can check that a
 *   reader holds the key without ever learning it.
 * - Plaintext is a small header plus the raw UTF-8 body, length-prefixed and
 *   padded to a size bucket (powers of two up to 1 MB, then 256 KB steps) so
 *   the ciphertext reveals only a coarse size class.
 */

import { EXPIRY_OPTIONS, FORMAT_VERSION, MAX_PADDED_BYTES, PBKDF2_ITERATIONS, bucketSize, type ContentKind, type ExpiryId, type PastePlaintext } from '../shared/format';

export { bucketSize };

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const AAD_V1 = enc.encode('cinder/v1');
export const MIN_PASSWORD_LENGTH = 12;

function aadV2(burn: boolean, expiry: ExpiryId): Uint8Array<ArrayBuffer> {
  return enc.encode(`cinder/v2|burn=${burn ? 1 : 0}|exp=${expiry}`);
}

export interface SealOptions {
  burn: boolean;
  expiry: ExpiryId;
}

export class WeakPasswordError extends Error {
  constructor() {
    super(`Use a password of at least ${MIN_PASSWORD_LENGTH} characters.`);
  }
}

export function passwordLongEnough(password: string): boolean {
  return Array.from(password.normalize('NFKC')).length >= MIN_PASSWORD_LENGTH;
}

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
    super(`This paste is too large. The limit is ${Math.round(limit / (1024 * 1024))} MB.`);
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
  keyBytes.fill(0); // best effort: the raw key lives on only inside the CryptoKey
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

/** Combine the random URL key with the password-derived bytes. Both inputs are wiped. */
export async function combinePasswordKey(urlKey: Uint8Array<ArrayBuffer>, passwordBytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const ikmBytes = new Uint8Array(urlKey.length + passwordBytes.length);
  ikmBytes.set(urlKey, 0);
  ikmBytes.set(passwordBytes, urlKey.length);
  urlKey.fill(0);
  passwordBytes.fill(0);
  const ikm = await subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveBits']);
  ikmBytes.fill(0);
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-512', salt: new Uint8Array(64), info: enc.encode('cinder/v2/password+url') }, ikm, 256));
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
  /** URL-fragment key (always present for new pastes, with or without a password). */
  fragmentKey?: string;
}

/** `opts` binds burn and expiry into the AEAD; without it the legacy v1 additional data is used (tests only). */
export async function seal(content: PastePlaintext, password?: string, iterations = PBKDF2_ITERATIONS, maxPadded = MAX_PADDED_BYTES, opts?: SealOptions): Promise<SealedPaste> {
  if (password && !passwordLongEnough(password)) throw new WeakPasswordError();
  const padded = pad(encodePayload(content), maxPadded);
  let keyBytes: Uint8Array<ArrayBuffer> = randomBytes(32);
  const out: Partial<SealedPaste> = {};
  out.fragmentKey = toB64url(keyBytes);
  if (password) {
    const salt = randomBytes(16);
    keyBytes = await combinePasswordKey(keyBytes, await passwordKeyBytes(password, salt, iterations));
    out.salt = toB64url(salt);
    out.iterations = iterations;
  }
  const { encKey, token } = await splitKey(keyBytes);
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: opts ? aadV2(opts.burn, opts.expiry) : AAD_V1 }, encKey, padded));
  return {
    ...out,
    ciphertext: toB64url(ct),
    size: padded.length,
    iv: toB64url(iv),
    tokenHash: await sha512Hex(fromB64url(token)),
  };
}

/** What a reader knows from the server's metadata, to verify the bound burn flag. */
export interface UnlockContext {
  burn: boolean;
}

/** Derive what a reader needs: the token to present and a function that decrypts. */
export async function unlock(keyBytes: Uint8Array<ArrayBuffer>) {
  const { encKey, token } = await splitKey(keyBytes);
  return {
    token,
    /**
     * With `ctx`, tries the v2 additional data (burn flag from the server, each expiry choice, since
     * the exact choice is not exposed), then the legacy v1 data. A server that flips the burn flag
     * or swaps in a different expiry makes a v2 paste fail to open; v1 pastes carry no such binding.
     */
    async decrypt(ciphertext: string, iv: string, ctx?: UnlockContext): Promise<PastePlaintext> {
      const aads = [...(ctx ? EXPIRY_OPTIONS.map((o) => aadV2(ctx.burn, o.id)) : []), AAD_V1];
      const ivBytes = fromB64url(iv);
      const ct = fromB64url(ciphertext);
      let padded: Uint8Array | null = null;
      for (const additionalData of aads) {
        try {
          padded = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: ivBytes, additionalData }, encKey, ct));
          break;
        } catch {
          /* try the next candidate */
        }
      }
      if (!padded) throw new DecryptError();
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
