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
 * - Plaintext is length-prefixed and padded to a power-of-two bucket so the
 *   ciphertext size reveals only a coarse size class.
 */

import { FORMAT_VERSION, MAX_PADDED_BYTES, PBKDF2_ITERATIONS, type PastePlaintext } from '../shared/format';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const AAD = enc.encode('cinder/v1');

export function toB64url(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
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

export function bucketSize(n: number): number {
  let size = 1024;
  while (size < n) size *= 2;
  return size;
}

export function pad(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const total = data.length + 4;
  if (total > MAX_PADDED_BYTES) throw new PasteTooLargeError();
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
  constructor() {
    super('This paste is too large. The limit is about 500 KB.');
  }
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
  iv: string;
  tokenHash: string;
  salt?: string;
  iterations?: number;
  /** URL-fragment key, only when no password is set. */
  fragmentKey?: string;
}

export async function seal(content: Omit<PastePlaintext, 'v'>, password?: string, iterations = PBKDF2_ITERATIONS): Promise<SealedPaste> {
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
  const plaintext: PastePlaintext = { v: FORMAT_VERSION, ...content };
  const padded = pad(enc.encode(JSON.stringify(plaintext)));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, encKey, padded));
  return {
    ...out,
    ciphertext: toB64url(ct),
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
      const parsed = JSON.parse(dec.decode(unpad(padded))) as PastePlaintext;
      if (parsed.v !== FORMAT_VERSION || typeof parsed.body !== 'string') throw new DecryptError();
      if (parsed.kind !== 'markdown' && parsed.kind !== 'code' && parsed.kind !== 'text') throw new DecryptError();
      return parsed;
    },
  };
}

export function keyFromFragment(fragment: string): Uint8Array<ArrayBuffer> | null {
  const k = fragment.replace(/^#/, '');
  if (!/^[A-Za-z0-9_-]{43}$/.test(k)) return null;
  const bytes = fromB64url(k);
  return bytes.length === 32 ? bytes : null;
}
