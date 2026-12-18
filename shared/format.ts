/**
 * Wire format and limits shared by the browser and the server.
 * The server only ever sees the fields in CreatePasteRequest: ciphertext,
 * IV, optional KDF salt, and a SHA-512 hash of a key-derived access token.
 */

export const FORMAT_VERSION = 1;

export const EXPIRY_OPTIONS = [
  { id: '3h', label: '3 hours', seconds: 3 * 3600 },
  { id: '6h', label: '6 hours', seconds: 6 * 3600 },
  { id: '12h', label: '12 hours', seconds: 12 * 3600 },
  { id: '1d', label: '1 day', seconds: 86400 },
  { id: '3d', label: '3 days', seconds: 3 * 86400 },
  { id: '7d', label: '7 days', seconds: 7 * 86400 },
  { id: '1mo', label: '1 month', seconds: 30 * 86400 },
  { id: '3mo', label: '3 months', seconds: 90 * 86400 },
  { id: '6mo', label: '6 months', seconds: 180 * 86400 },
] as const;

export type ExpiryId = (typeof EXPIRY_OPTIONS)[number]['id'];
export const DEFAULT_EXPIRY: ExpiryId = '1d';
/** Hard ceiling: six months. */
export const MAX_TTL_SECONDS = 180 * 86400;

export function expirySeconds(id: string): number | null {
  const opt = EXPIRY_OPTIONS.find((o) => o.id === id);
  return opt ? opt.seconds : null;
}

/** PBKDF2-HMAC-SHA512 iterations for paste passwords (OWASP 2023+ guidance is >= 210,000). */
export const PBKDF2_ITERATIONS = 600_000;
export const MIN_PBKDF2_ITERATIONS = 210_000;
export const MAX_PBKDF2_ITERATIONS = 5_000_000;

/** Largest padded plaintext, in bytes. */
export const MAX_PADDED_BYTES = 512 * 1024;
/** Largest base64url ciphertext the server accepts (padded plaintext + GCM tag). */
export const MAX_CIPHERTEXT_CHARS = Math.ceil(((MAX_PADDED_BYTES + 16) * 4) / 3) + 4;

export const ID_BYTES = 16; // 128-bit paste IDs
export const ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;
export const B64URL_PATTERN = /^[A-Za-z0-9_-]*$/;
export const IV_PATTERN = /^[A-Za-z0-9_-]{16}$/; // 12 bytes
export const SALT_PATTERN = /^[A-Za-z0-9_-]{22}$/; // 16 bytes
export const HEX512_PATTERN = /^[0-9a-f]{128}$/;
export const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/; // 32 bytes

export type ContentKind = 'markdown' | 'code' | 'text';

/** What lives inside the ciphertext. The server never sees any of this. */
export interface PastePlaintext {
  v: typeof FORMAT_VERSION;
  kind: ContentKind;
  lang?: string;
  body: string;
}

export interface CreatePasteRequest {
  ciphertext: string; // base64url
  iv: string; // base64url, 12 bytes
  salt?: string; // base64url, 16 bytes: present only for password pastes
  iterations?: number; // present only for password pastes
  tokenHash: string; // hex SHA-512 of the access token
  expiry: ExpiryId;
  burn: boolean;
}

export interface CreatePasteResponse {
  id: string;
  expiresAt: number;
}

export interface PasteMeta {
  hasPassword: boolean;
  salt?: string;
  iterations?: number;
  burn: boolean;
  createdAt: number;
  expiresAt: number;
}

export interface OpenPasteResponse {
  ciphertext: string;
  iv: string;
  burned: boolean;
}

export interface AdminPasteRow {
  id: string;
  createdAt: number;
  expiresAt: number;
  size: number;
  burn: boolean;
  hasPassword: boolean;
}

export interface AdminListResponse {
  count: number;
  totalBytes: number;
  pastes: AdminPasteRow[];
}

/** Strict validation of a create request; returns an error string or the clean value. */
export function validateCreate(input: unknown): { ok: true; value: CreatePasteRequest } | { ok: false; error: string } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, error: 'Body must be a JSON object.' };
  const o = input as Record<string, unknown>;
  const allowed = new Set(['ciphertext', 'iv', 'salt', 'iterations', 'tokenHash', 'expiry', 'burn']);
  for (const k of Object.keys(o)) if (!allowed.has(k)) return { ok: false, error: `Unknown field: ${k}` };

  const { ciphertext, iv, salt, iterations, tokenHash, expiry, burn } = o;
  if (typeof ciphertext !== 'string' || ciphertext.length < 24 || ciphertext.length > MAX_CIPHERTEXT_CHARS || !B64URL_PATTERN.test(ciphertext))
    return { ok: false, error: 'Invalid ciphertext.' };
  if (typeof iv !== 'string' || !IV_PATTERN.test(iv)) return { ok: false, error: 'Invalid IV.' };
  if (typeof tokenHash !== 'string' || !HEX512_PATTERN.test(tokenHash)) return { ok: false, error: 'Invalid token hash.' };
  if (typeof expiry !== 'string' || expirySeconds(expiry) === null) return { ok: false, error: 'Invalid expiry.' };
  if (typeof burn !== 'boolean') return { ok: false, error: 'Invalid burn flag.' };

  const hasSalt = salt !== undefined;
  const hasIter = iterations !== undefined;
  if (hasSalt !== hasIter) return { ok: false, error: 'Salt and iterations go together.' };
  if (hasSalt) {
    if (typeof salt !== 'string' || !SALT_PATTERN.test(salt)) return { ok: false, error: 'Invalid salt.' };
    if (typeof iterations !== 'number' || !Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS)
      return { ok: false, error: 'Invalid iterations.' };
  }
  const value: CreatePasteRequest = { ciphertext, iv, tokenHash, expiry: expiry as ExpiryId, burn };
  if (hasSalt) {
    value.salt = salt as string;
    value.iterations = iterations as number;
  }
  return { ok: true, value };
}
