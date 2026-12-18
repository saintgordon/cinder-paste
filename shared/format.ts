/**
 * Wire format and limits shared by the browser and the server.
 * The server only ever sees ciphertext (in chunks), the IV, an optional KDF
 * salt, and a SHA-512 hash of a key-derived access token.
 */

export const FORMAT_VERSION = 2;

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

/* --------------------------------- Limits --------------------------------- */

const KiB = 1024;
const MiB = 1024 * 1024;

/** Paste size limits, measured on the padded plaintext. Visitors in Australia get 5 MB. */
export const LIMIT_AUSTRALIA = 5 * MiB;
export const LIMIT_ELSEWHERE = 1 * MiB;
/** Absolute ceiling the server ever accepts. */
export const MAX_PADDED_BYTES = LIMIT_AUSTRALIA;

export function limitForCountry(country: string | null | undefined): number {
  return (country ?? '').toUpperCase() === 'AU' ? LIMIT_AUSTRALIA : LIMIT_ELSEWHERE;
}

/**
 * Padding buckets: powers of two from 1 KB to 1 MB, then 256 KB steps.
 * The server sees only the bucket, never the exact length.
 */
export function bucketSize(n: number): number {
  if (n <= 1 * MiB) {
    let size = 1 * KiB;
    while (size < n) size *= 2;
    return size;
  }
  return Math.ceil(n / (256 * KiB)) * 256 * KiB;
}

export function isBucket(n: number): boolean {
  return Number.isInteger(n) && n >= KiB && n <= MAX_PADDED_BYTES && bucketSize(n) === n;
}

/** Length of the unpadded base64url ciphertext for a padded plaintext size (AES-GCM adds a 16-byte tag). */
export function ciphertextChars(paddedBytes: number): number {
  return Math.ceil(((paddedBytes + 16) * 4) / 3);
}

/** Uploads and downloads move in chunks small enough for a serverless request (< 4.5 MB). */
export const CHUNK_CHARS = 3_000_000;
export const MAX_CHUNKS = Math.ceil(ciphertextChars(MAX_PADDED_BYTES) / CHUNK_CHARS);

export function chunkCount(totalChars: number): number {
  return Math.max(1, Math.ceil(totalChars / CHUNK_CHARS));
}

export function chunkLength(totalChars: number, index: number): number {
  return Math.max(0, Math.min(CHUNK_CHARS, totalChars - index * CHUNK_CHARS));
}

/** Storage: the free Upstash plan holds 250 MB; keep at least 5 MB free, deleting the oldest pastes first. */
export const DEFAULT_STORAGE_CAPACITY = 250_000_000;
export const STORAGE_HEADROOM = 5 * MiB;
/** Rough per-paste overhead (keys, metadata) counted on top of the ciphertext. */
export const PASTE_OVERHEAD_BYTES = 600;
/** Per-client upload budget, to stop one client from churning everyone's pastes out of storage. */
export const UPLOAD_BUDGET_BYTES = 25 * MiB;
export const UPLOAD_BUDGET_WINDOW = 3600;
/** How long a multi-chunk upload has to finish, and how long a burned multi-chunk paste stays downloadable. */
export const CHUNK_WINDOW_SECONDS = 600;

/* ------------------------------- Identifiers ------------------------------ */

export const ID_BYTES = 16; // 128-bit paste IDs
export const ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;
export const B64URL_PATTERN = /^[A-Za-z0-9_-]*$/;
export const IV_PATTERN = /^[A-Za-z0-9_-]{16}$/; // 12 bytes
export const SALT_PATTERN = /^[A-Za-z0-9_-]{22}$/; // 16 bytes
export const HEX512_PATTERN = /^[0-9a-f]{128}$/;
export const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/; // 32 bytes

/* --------------------------------- Shapes --------------------------------- */

export type ContentKind = 'markdown' | 'code' | 'text';

/** What lives inside the ciphertext. The server never sees any of this. */
export interface PastePlaintext {
  kind: ContentKind;
  lang?: string;
  body: string;
}

export interface CreatePasteRequest {
  iv: string; // base64url, 12 bytes
  salt?: string; // base64url, 16 bytes: present only for password pastes
  iterations?: number; // present only for password pastes
  tokenHash: string; // hex SHA-512 of the access token
  expiry: ExpiryId;
  burn: boolean;
  size: number; // padded plaintext bytes (a bucket size)
  chunks: number; // how many ciphertext chunks make up the paste
  data: string; // chunk 0 of the base64url ciphertext
}

export interface CreatePasteResponse {
  id: string;
  expiresAt: number;
  /** Present when more chunks must follow; authorises POST /api/paste/:id/chunk. */
  uploadToken?: string;
}

export interface UploadChunkRequest {
  uploadToken: string;
  index: number;
  data: string;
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
  iv: string;
  data: string; // chunk 0
  chunks: number;
  burned: boolean;
}

export interface ReadChunkResponse {
  data: string;
}

export interface LimitsResponse {
  maxBytes: number;
  inAustralia: boolean;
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
  capacityBytes: number;
  pastes: AdminPasteRow[];
}

/* ------------------------------- Validation ------------------------------- */

type Result<T> = { ok: true; value: T } | { ok: false; error: string; status?: number };

/** Strict validation of a create request against the caller's size limit. */
export function validateCreate(input: unknown, maxPadded: number): Result<CreatePasteRequest> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, error: 'Body must be a JSON object.' };
  const o = input as Record<string, unknown>;
  const allowed = new Set(['iv', 'salt', 'iterations', 'tokenHash', 'expiry', 'burn', 'size', 'chunks', 'data']);
  for (const k of Object.keys(o)) if (!allowed.has(k)) return { ok: false, error: `Unknown field: ${k}` };

  const { iv, salt, iterations, tokenHash, expiry, burn, size, chunks, data } = o;
  if (typeof iv !== 'string' || !IV_PATTERN.test(iv)) return { ok: false, error: 'Invalid IV.' };
  if (typeof tokenHash !== 'string' || !HEX512_PATTERN.test(tokenHash)) return { ok: false, error: 'Invalid token hash.' };
  if (typeof expiry !== 'string' || expirySeconds(expiry) === null) return { ok: false, error: 'Invalid expiry.' };
  if (typeof burn !== 'boolean') return { ok: false, error: 'Invalid burn flag.' };
  if (typeof size !== 'number' || !isBucket(size)) return { ok: false, error: 'Invalid size.' };
  if (size > maxPadded)
    return {
      ok: false,
      status: 413,
      error: maxPadded === LIMIT_AUSTRALIA ? 'This paste is too large. The limit is 5 MB.' : 'This paste is too large. The limit is 1 MB (5 MB in Australia).',
    };
  const total = ciphertextChars(size);
  if (typeof chunks !== 'number' || chunks !== chunkCount(total)) return { ok: false, error: 'Invalid chunk count.' };
  if (typeof data !== 'string' || data.length !== chunkLength(total, 0) || !B64URL_PATTERN.test(data)) return { ok: false, error: 'Invalid ciphertext.' };

  const hasSalt = salt !== undefined;
  const hasIter = iterations !== undefined;
  if (hasSalt !== hasIter) return { ok: false, error: 'Salt and iterations go together.' };
  if (hasSalt) {
    if (typeof salt !== 'string' || !SALT_PATTERN.test(salt)) return { ok: false, error: 'Invalid salt.' };
    if (typeof iterations !== 'number' || !Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS)
      return { ok: false, error: 'Invalid iterations.' };
  }
  const value: CreatePasteRequest = { iv, tokenHash, expiry: expiry as ExpiryId, burn, size, chunks, data };
  if (hasSalt) {
    value.salt = salt as string;
    value.iterations = iterations as number;
  }
  return { ok: true, value };
}
