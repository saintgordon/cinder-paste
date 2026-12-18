import { Redis } from '@upstash/redis';
import { CHUNK_WINDOW_SECONDS, chunkLength, type AdminPasteRow } from '../shared/format.js';

/** A new paste. Everything here is either ciphertext or non-secret metadata. */
export interface NewPaste {
  iv: string;
  salt?: string;
  iterations?: number;
  tokenHash: string;
  burn: boolean;
  createdAt: number;
  expiresAt: number;
  ttlSeconds: number;
  /** Number of ciphertext chunks; chunk 0 arrives with the create call. */
  chunks: number;
  firstChunk: string;
  /** Total base64url ciphertext length across all chunks. */
  totalChars: number;
  /** Bytes this paste is charged against storage. */
  storedBytes: number;
  /** SHA-512 of the upload token, for pastes that still need more chunks. */
  uploadTokenHash?: string;
}

export interface PasteMetaRecord {
  burn: boolean;
  createdAt: number;
  expiresAt: number;
  salt?: string;
  iterations?: number;
}

export interface SpacePolicy {
  capacity: number;
  headroom: number;
}

export type CreateResult = { status: 'created'; evicted: number } | { status: 'exists' } | { status: 'too_big' };

export type ChunkUploadResult = 'stored' | 'complete' | 'not_found' | 'denied' | 'bad_chunk';

export type OpenResult =
  | { status: 'ok'; iv: string; data: string; chunks: number; burned: boolean }
  | { status: 'not_found' }
  | { status: 'denied' };

export type ReadChunkResult = { status: 'ok'; data: string } | { status: 'not_found' } | { status: 'denied' };

export interface Store {
  /** Frees space (expired first, then oldest) so `headroom` stays free after this paste, then stores it. */
  createPaste(id: string, paste: NewPaste, policy: SpacePolicy): Promise<CreateResult>;
  putChunk(id: string, index: number, uploadTokenHash: string, data: string): Promise<ChunkUploadResult>;
  getMeta(id: string): Promise<PasteMetaRecord | null>;
  /** Atomically verify the token hash and, for burn pastes, delete in the same step. */
  openPaste(id: string, tokenHash: string): Promise<OpenResult>;
  readChunk(id: string, index: number, tokenHash: string): Promise<ReadChunkResult>;
  deletePaste(id: string): Promise<boolean>;
  listPastes(): Promise<AdminPasteRow[]>;
  usedBytes(): Promise<number>;
  /** Fixed-window counter. Adds `amount` (default 1) and returns the new total. */
  hit(key: string, windowSeconds: number, amount?: number): Promise<number>;
  /** Current count without incrementing (0 when absent or expired). */
  peek(key: string): Promise<number>;
  setSession(hash: string, ttlSeconds: number): Promise<void>;
  hasSession(hash: string): Promise<boolean>;
  deleteSession(hash: string): Promise<void>;
}

/* ------------------------------------------------------------------ */
/* In-memory store: used by tests and local development.               */
/* ------------------------------------------------------------------ */

interface MemRec {
  p: NewPaste;
  chunks: (string | undefined)[];
  ready: boolean;
  /** When the record disappears: the paste's expiry, or the upload window while pending. */
  until: number;
}

export class MemoryStore implements Store {
  private pastes = new Map<string, MemRec>();
  private claims = new Map<string, { tokenHash: string; chunks: (string | undefined)[]; until: number }>();
  private counters = new Map<string, { n: number; until: number }>();
  private sessions = new Map<string, number>();
  now: () => number = () => Date.now();

  private purge() {
    const now = this.now();
    for (const [id, r] of this.pastes) if (r.until <= now) this.pastes.delete(id);
    for (const [id, c] of this.claims) if (c.until <= now) this.claims.delete(id);
  }

  private live(id: string) {
    this.purge();
    return this.pastes.get(id);
  }

  async usedBytes() {
    this.purge();
    let total = 0;
    for (const r of this.pastes.values()) total += r.p.storedBytes;
    return total;
  }

  async createPaste(id: string, p: NewPaste, policy: SpacePolicy): Promise<CreateResult> {
    if (this.live(id)) return { status: 'exists' };
    const limit = policy.capacity - policy.headroom - p.storedBytes;
    if (limit < 0) return { status: 'too_big' };
    let evicted = 0;
    while ((await this.usedBytes()) > limit) {
      const oldest = [...this.pastes.entries()].sort((a, b) => a[1].p.createdAt - b[1].p.createdAt)[0];
      if (!oldest) break;
      this.pastes.delete(oldest[0]);
      evicted++;
    }
    const pending = p.chunks > 1;
    const chunks: (string | undefined)[] = new Array(p.chunks).fill(undefined);
    chunks[0] = p.firstChunk;
    this.pastes.set(id, { p: { ...p }, chunks, ready: !pending, until: pending ? this.now() + CHUNK_WINDOW_SECONDS * 1000 : p.expiresAt });
    return { status: 'created', evicted };
  }

  async putChunk(id: string, index: number, uploadTokenHash: string, data: string): Promise<ChunkUploadResult> {
    const r = this.live(id);
    if (!r || r.ready) return 'not_found';
    if (r.p.uploadTokenHash !== uploadTokenHash) return 'denied';
    if (!Number.isInteger(index) || index < 1 || index >= r.p.chunks) return 'bad_chunk';
    if (data.length !== chunkLength(r.p.totalChars, index)) return 'bad_chunk';
    r.chunks[index] = data;
    if (r.chunks.every((c) => c !== undefined)) {
      r.ready = true;
      r.until = r.p.expiresAt;
      return 'complete';
    }
    return 'stored';
  }

  async getMeta(id: string) {
    const r = this.live(id);
    if (!r || !r.ready) return null;
    const meta: PasteMetaRecord = { burn: r.p.burn, createdAt: r.p.createdAt, expiresAt: r.p.expiresAt };
    if (r.p.salt) {
      meta.salt = r.p.salt;
      meta.iterations = r.p.iterations;
    }
    return meta;
  }

  async openPaste(id: string, tokenHash: string): Promise<OpenResult> {
    const r = this.live(id);
    if (!r || !r.ready) return { status: 'not_found' };
    if (r.p.tokenHash !== tokenHash) return { status: 'denied' };
    if (r.p.burn) {
      this.pastes.delete(id);
      if (r.p.chunks > 1) this.claims.set(id, { tokenHash, chunks: [...r.chunks], until: this.now() + CHUNK_WINDOW_SECONDS * 1000 });
    }
    return { status: 'ok', iv: r.p.iv, data: r.chunks[0]!, chunks: r.p.chunks, burned: r.p.burn };
  }

  async readChunk(id: string, index: number, tokenHash: string): Promise<ReadChunkResult> {
    const r = this.live(id);
    if (r && r.ready) {
      if (r.p.tokenHash !== tokenHash) return { status: 'denied' };
      const data = r.chunks[index];
      return index >= 1 && data !== undefined ? { status: 'ok', data } : { status: 'not_found' };
    }
    const c = this.claims.get(id);
    if (!c) return { status: 'not_found' };
    if (c.tokenHash !== tokenHash) return { status: 'denied' };
    const data = c.chunks[index];
    if (index < 1 || data === undefined) return { status: 'not_found' };
    c.chunks[index] = undefined; // burned chunks can be read once
    return { status: 'ok', data };
  }

  async deletePaste(id: string) {
    const had = !!this.live(id);
    this.pastes.delete(id);
    this.claims.delete(id);
    return had;
  }

  async listPastes(): Promise<AdminPasteRow[]> {
    this.purge();
    const rows: AdminPasteRow[] = [];
    for (const [id, r] of this.pastes) {
      if (!r.ready) continue;
      rows.push({ id, createdAt: r.p.createdAt, expiresAt: r.p.expiresAt, size: r.p.storedBytes, burn: r.p.burn, hasPassword: !!r.p.salt });
    }
    return rows.sort((a, b) => b.createdAt - a.createdAt);
  }

  async hit(key: string, windowSeconds: number, amount = 1) {
    const now = this.now();
    const c = this.counters.get(key);
    if (!c || c.until <= now) {
      this.counters.set(key, { n: amount, until: now + windowSeconds * 1000 });
      return amount;
    }
    c.n += amount;
    return c.n;
  }

  async peek(key: string) {
    const c = this.counters.get(key);
    return c && c.until > this.now() ? c.n : 0;
  }

  async setSession(hash: string, ttlSeconds: number) {
    this.sessions.set(hash, this.now() + ttlSeconds * 1000);
  }
  async hasSession(hash: string) {
    const until = this.sessions.get(hash);
    if (!until) return false;
    if (until <= this.now()) {
      this.sessions.delete(hash);
      return false;
    }
    return true;
  }
  async deleteSession(hash: string) {
    this.sessions.delete(hash);
  }
}

/* ------------------------------------------------------------------ */
/* Redis store (Upstash): production.                                  */
/*                                                                     */
/* paste:{id}         hash: c (chunk 0), iv, th, b, cr, ex, s, it,     */
/*                    n (chunks), tc (total chars), sz (stored bytes), */
/*                    st ('p' pending / 'r' ready), ut, ttl, got       */
/* paste:{id}:c:{i}   chunk i (i >= 1)                                 */
/* claim:{id}         hash: th, while a burned multi-chunk paste is    */
/*                    being downloaded                                 */
/* pastes:index       zset id -> expiry (purging and the admin list)   */
/* pastes:created     zset id -> createdAt (oldest-first eviction)     */
/* pastes:bytes       hash id -> stored bytes                          */
/* pastes:total       running total of stored bytes                    */
/* Every script touches only the keys it is passed.                    */
/* ------------------------------------------------------------------ */

const PASTE = (id: string) => `paste:${id}`;
const CHUNK = (id: string, i: number) => `paste:${id}:c:${i}`;
const CLAIM = (id: string) => `claim:${id}`;
const INDEX = 'pastes:index';
const CREATED = 'pastes:created';
const BYTES = 'pastes:bytes';
const TOTAL = 'pastes:total';
const SESSION = (h: string) => `session:${h}`;
const RL = (k: string) => `rl:${k}`;

const chunkKeys = (id: string, n: number) => Array.from({ length: Math.max(0, n - 1) }, (_, i) => CHUNK(id, i + 1));

// KEYS: paste, index, created, bytes, total. ARGV: keyTtl, indexScore, createdAt, id, storedBytes, field, value, ...
const CREATE_SCRIPT = `
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1], unpack(ARGV, 6))
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
redis.call('ZADD', KEYS[2], tonumber(ARGV[2]), ARGV[4])
redis.call('ZADD', KEYS[3], tonumber(ARGV[3]), ARGV[4])
redis.call('HSET', KEYS[4], ARGV[4], ARGV[5])
redis.call('INCRBY', KEYS[5], tonumber(ARGV[5]))
return 1
`;

// KEYS: paste, index, chunk keys 1..n-1. ARGV: index, uploadTokenHash, id.
const FINALIZE_SCRIPT = `
if redis.call('HGET', KEYS[1], 'st') ~= 'p' then return 0 end
if redis.call('HGET', KEYS[1], 'ut') ~= ARGV[2] then return -1 end
if redis.call('HSETNX', KEYS[1], 'r' .. ARGV[1], '1') == 1 then redis.call('HINCRBY', KEYS[1], 'got', 1) end
local got = tonumber(redis.call('HGET', KEYS[1], 'got') or '0')
local n = tonumber(redis.call('HGET', KEYS[1], 'n'))
if got < n - 1 then return 1 end
local ttl = tonumber(redis.call('HGET', KEYS[1], 'ttl'))
redis.call('HSET', KEYS[1], 'st', 'r')
redis.call('HDEL', KEYS[1], 'ut')
redis.call('EXPIRE', KEYS[1], ttl)
for i = 3, #KEYS do redis.call('EXPIRE', KEYS[i], ttl) end
redis.call('ZADD', KEYS[2], tonumber(redis.call('HGET', KEYS[1], 'ex')), ARGV[3])
return 2
`;

// KEYS: paste, index, created, bytes, total, claim, chunk keys... ARGV: tokenHash, id, claimTtl.
const OPEN_SCRIPT = `
local th = redis.call('HGET', KEYS[1], 'th')
if not th then return {0} end
local st = redis.call('HGET', KEYS[1], 'st')
if st == 'p' then return {0} end
if th ~= ARGV[1] then return {-1} end
local c = redis.call('HGET', KEYS[1], 'c')
local iv = redis.call('HGET', KEYS[1], 'iv')
local b = redis.call('HGET', KEYS[1], 'b')
local n = redis.call('HGET', KEYS[1], 'n') or '1'
if b == '1' then
  local sz = tonumber(redis.call('HGET', KEYS[4], ARGV[2]) or '0')
  redis.call('DEL', KEYS[1])
  redis.call('ZREM', KEYS[2], ARGV[2])
  redis.call('ZREM', KEYS[3], ARGV[2])
  redis.call('HDEL', KEYS[4], ARGV[2])
  if sz > 0 then redis.call('DECRBY', KEYS[5], sz) end
  if tonumber(n) > 1 then
    redis.call('HSET', KEYS[6], 'th', th)
    redis.call('EXPIRE', KEYS[6], tonumber(ARGV[3]))
    for i = 7, #KEYS do redis.call('EXPIRE', KEYS[i], tonumber(ARGV[3])) end
  end
end
return {1, c, iv, b, n}
`;

// KEYS: paste, claim, chunk. ARGV: tokenHash.
const READ_SCRIPT = `
local th = redis.call('HGET', KEYS[1], 'th')
if th and redis.call('HGET', KEYS[1], 'st') ~= 'p' then
  if th ~= ARGV[1] then return {-1} end
  local d = redis.call('GET', KEYS[3])
  if not d then return {0} end
  return {1, d}
end
local cth = redis.call('HGET', KEYS[2], 'th')
if not cth then return {0} end
if cth ~= ARGV[1] then return {-1} end
local d = redis.call('GET', KEYS[3])
if not d then return {0} end
redis.call('DEL', KEYS[3])
return {1, d}
`;

// KEYS: paste, index, created, bytes, total, claim, chunk keys... ARGV: id.
const DELETE_SCRIPT = `
local existed = redis.call('EXISTS', KEYS[1])
local sz = tonumber(redis.call('HGET', KEYS[4], ARGV[1]) or '0')
for i = 1, #KEYS do
  if i == 1 or i >= 6 then redis.call('DEL', KEYS[i]) end
end
redis.call('ZREM', KEYS[2], ARGV[1])
redis.call('ZREM', KEYS[3], ARGV[1])
redis.call('HDEL', KEYS[4], ARGV[1])
if sz > 0 then redis.call('DECRBY', KEYS[5], sz) end
return {existed, sz}
`;

// Drop accounting for pastes whose keys have already expired. KEYS: index, created, bytes, total. ARGV: now.
const PURGE_SCRIPT = `
local ids = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, 500)
local freed = 0
for _, id in ipairs(ids) do
  freed = freed + tonumber(redis.call('HGET', KEYS[3], id) or '0')
  redis.call('HDEL', KEYS[3], id)
  redis.call('ZREM', KEYS[2], id)
  redis.call('ZREM', KEYS[1], id)
end
if freed > 0 then redis.call('DECRBY', KEYS[4], freed) end
local total = tonumber(redis.call('GET', KEYS[4]) or '0')
if total < 0 then redis.call('SET', KEYS[4], 0) end
return #ids
`;

const HIT_SCRIPT = `
local n = redis.call('INCRBY', KEYS[1], tonumber(ARGV[2]))
if n == tonumber(ARGV[2]) then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])) end
return n
`;

type Raw = Record<string, unknown> | unknown[] | null | undefined;

/**
 * HMGET results come back as an array in field order when automatic
 * deserialization is off, and as an object when it is on. Accept both.
 */
export function fieldsOf(names: string[], raw: Raw): Record<string, string | null> | null {
  if (!raw) return null;
  const out: Record<string, string | null> = {};
  names.forEach((n, i) => {
    const v = Array.isArray(raw) ? raw[i] : (raw as Record<string, unknown>)[n];
    out[n] = v === null || v === undefined ? null : String(v);
  });
  return out;
}

const META_FIELDS = ['b', 'cr', 'ex', 's', 'it', 'st'];

export class RedisStore implements Store {
  constructor(private redis: Redis) {}

  private async chunksOf(id: string): Promise<number> {
    const n = await this.redis.hget<string>(PASTE(id), 'n');
    return Math.max(1, Number(n ?? 1) || 1);
  }

  async usedBytes() {
    await this.redis.eval(PURGE_SCRIPT, [INDEX, CREATED, BYTES, TOTAL], [Date.now()]);
    return Math.max(0, Number((await this.redis.get<string>(TOTAL)) ?? 0));
  }

  private async makeRoom(needed: number, policy: SpacePolicy): Promise<number | null> {
    const limit = policy.capacity - policy.headroom - needed;
    if (limit < 0) return null;
    let used = await this.usedBytes();
    let evicted = 0;
    while (used > limit) {
      const oldest = await this.redis.zrange<string[]>(CREATED, 0, 9);
      if (oldest.length === 0) break;
      for (const id of oldest) {
        if (used <= limit) break;
        const before = used;
        await this.deletePaste(id);
        used = Math.max(0, Number((await this.redis.get<string>(TOTAL)) ?? 0));
        if (used < before) evicted++;
        else {
          // Accounting with no paste behind it: drop it so the loop can't stall.
          await this.redis.zrem(CREATED, id);
        }
      }
    }
    return evicted;
  }

  async createPaste(id: string, p: NewPaste, policy: SpacePolicy): Promise<CreateResult> {
    const evicted = await this.makeRoom(p.storedBytes, policy);
    if (evicted === null) return { status: 'too_big' };
    const pending = p.chunks > 1;
    const fields: (string | number)[] = [
      'c', p.firstChunk, 'iv', p.iv, 'th', p.tokenHash, 'b', p.burn ? '1' : '0', 'cr', p.createdAt, 'ex', p.expiresAt,
      'n', p.chunks, 'tc', p.totalChars, 'sz', p.storedBytes, 'st', pending ? 'p' : 'r', 'ttl', p.ttlSeconds, 'got', 0,
    ];
    if (p.salt && p.iterations) fields.push('s', p.salt, 'it', p.iterations);
    if (pending && p.uploadTokenHash) fields.push('ut', p.uploadTokenHash);
    const keyTtl = pending ? CHUNK_WINDOW_SECONDS : p.ttlSeconds;
    const indexScore = pending ? p.createdAt + CHUNK_WINDOW_SECONDS * 1000 : p.expiresAt;
    const r = await this.redis.eval(CREATE_SCRIPT, [PASTE(id), INDEX, CREATED, BYTES, TOTAL], [keyTtl, indexScore, p.createdAt, id, p.storedBytes, ...fields.map(String)]);
    return Number(r) === 1 ? { status: 'created', evicted } : { status: 'exists' };
  }

  async putChunk(id: string, index: number, uploadTokenHash: string, data: string): Promise<ChunkUploadResult> {
    const h = fieldsOf(['st', 'ut', 'n', 'tc'], (await this.redis.hmget(PASTE(id), 'st', 'ut', 'n', 'tc')) as Raw);
    if (!h || h.st !== 'p') return 'not_found';
    if (h.ut !== uploadTokenHash) return 'denied';
    const n = Number(h.n);
    if (!Number.isInteger(index) || index < 1 || index >= n) return 'bad_chunk';
    if (data.length !== chunkLength(Number(h.tc), index)) return 'bad_chunk';
    await this.redis.set(CHUNK(id, index), data, { ex: CHUNK_WINDOW_SECONDS });
    const r = Number(await this.redis.eval(FINALIZE_SCRIPT, [PASTE(id), INDEX, ...chunkKeys(id, n)], [index, uploadTokenHash, id]));
    if (r === 0) return 'not_found';
    if (r === -1) return 'denied';
    return r === 2 ? 'complete' : 'stored';
  }

  async getMeta(id: string) {
    const h = fieldsOf(META_FIELDS, (await this.redis.hmget(PASTE(id), ...META_FIELDS)) as Raw);
    if (!h || h.cr === null || h.st === 'p') return null;
    const meta: PasteMetaRecord = { burn: h.b === '1', createdAt: Number(h.cr), expiresAt: Number(h.ex) };
    if (h.s) {
      meta.salt = h.s;
      meta.iterations = Number(h.it);
    }
    return meta;
  }

  async openPaste(id: string, tokenHash: string): Promise<OpenResult> {
    const n = await this.chunksOf(id);
    const keys = [PASTE(id), INDEX, CREATED, BYTES, TOTAL, CLAIM(id), ...chunkKeys(id, n)];
    const r = (await this.redis.eval(OPEN_SCRIPT, keys, [tokenHash, id, CHUNK_WINDOW_SECONDS])) as unknown[];
    const code = Number(r?.[0]);
    if (code === 0) return { status: 'not_found' };
    if (code === -1) return { status: 'denied' };
    return { status: 'ok', data: String(r[1]), iv: String(r[2]), burned: String(r[3]) === '1', chunks: Number(r[4] ?? 1) };
  }

  async readChunk(id: string, index: number, tokenHash: string): Promise<ReadChunkResult> {
    if (!Number.isInteger(index) || index < 1) return { status: 'not_found' };
    const r = (await this.redis.eval(READ_SCRIPT, [PASTE(id), CLAIM(id), CHUNK(id, index)], [tokenHash])) as unknown[];
    const code = Number(r?.[0]);
    if (code === 0) return { status: 'not_found' };
    if (code === -1) return { status: 'denied' };
    return { status: 'ok', data: String(r[1]) };
  }

  async deletePaste(id: string) {
    const n = await this.chunksOf(id);
    const keys = [PASTE(id), INDEX, CREATED, BYTES, TOTAL, CLAIM(id), ...chunkKeys(id, n)];
    const r = (await this.redis.eval(DELETE_SCRIPT, keys, [id])) as unknown[];
    return Number(r?.[0]) === 1;
  }

  async listPastes(): Promise<AdminPasteRow[]> {
    await this.usedBytes(); // purges expired accounting
    const ids = await this.redis.zrange<string[]>(CREATED, 0, 999, { rev: true });
    if (ids.length === 0) return [];
    const p = this.redis.pipeline();
    for (const id of ids) {
      p.hmget(PASTE(id), ...META_FIELDS);
      p.hget(BYTES, id);
    }
    const res = await p.exec();
    const rows: AdminPasteRow[] = [];
    ids.forEach((id, i) => {
      const h = fieldsOf(META_FIELDS, res[i * 2] as Raw);
      if (!h || h.cr === null || h.st === 'p') return;
      rows.push({ id, burn: h.b === '1', createdAt: Number(h.cr), expiresAt: Number(h.ex), hasPassword: !!h.s, size: Number(res[i * 2 + 1] ?? 0) });
    });
    return rows;
  }

  async hit(key: string, windowSeconds: number, amount = 1) {
    return Number(await this.redis.eval(HIT_SCRIPT, [RL(key)], [windowSeconds, amount]));
  }

  async peek(key: string) {
    return Number((await this.redis.get<string>(RL(key))) ?? 0);
  }

  async setSession(hash: string, ttlSeconds: number) {
    await this.redis.set(SESSION(hash), '1', { ex: ttlSeconds });
  }
  async hasSession(hash: string) {
    return (await this.redis.exists(SESSION(hash))) === 1;
  }
  async deleteSession(hash: string) {
    await this.redis.del(SESSION(hash));
  }
}

let cached: Store | null = null;

/** Redis store from env, or an in-memory store for local development and tests (never on Vercel). */
export function getStore(): Store {
  if (cached) return cached;
  const url = process.env.KV_REST_API_URL ?? process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN ?? process.env.UPSTASH_REDIS_REST_TOKEN;
  if (url && token) {
    cached = new RedisStore(new Redis({ url, token, automaticDeserialization: false }));
  } else if (process.env.VERCEL === '1') {
    // Serverless instances don't share memory: never fall back to it on Vercel.
    throw new Error('Storage is not configured.');
  } else {
    cached = new MemoryStore();
  }
  return cached;
}

export function setStoreForTests(store: Store | null) {
  cached = store;
}
