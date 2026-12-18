import { Redis } from '@upstash/redis';
import type { AdminPasteRow } from '../shared/format.js';

/** A stored paste. Everything here is either ciphertext or non-secret metadata. */
export interface StoredPaste {
  ciphertext: string;
  iv: string;
  salt?: string;
  iterations?: number;
  tokenHash: string;
  burn: boolean;
  createdAt: number;
  expiresAt: number;
}

export type OpenResult =
  | { status: 'ok'; ciphertext: string; iv: string; burned: boolean }
  | { status: 'not_found' }
  | { status: 'denied' };

export interface Store {
  createPaste(id: string, paste: StoredPaste, ttlSeconds: number): Promise<boolean>;
  getMeta(id: string): Promise<Omit<StoredPaste, 'ciphertext' | 'iv' | 'tokenHash'> | null>;
  /** Atomically verify the token hash and, for burn pastes, delete in the same step. */
  openPaste(id: string, tokenHash: string): Promise<OpenResult>;
  deletePaste(id: string): Promise<boolean>;
  listPastes(): Promise<AdminPasteRow[]>;
  /** Fixed-window counter. Returns the count after incrementing. */
  hit(key: string, windowSeconds: number): Promise<number>;
  /** Current count without incrementing (0 when absent or expired). */
  peek(key: string): Promise<number>;
  setSession(hash: string, ttlSeconds: number): Promise<void>;
  hasSession(hash: string): Promise<boolean>;
  deleteSession(hash: string): Promise<void>;
}

const PASTE = (id: string) => `paste:${id}`;
const INDEX = 'pastes:index';
const SESSION = (h: string) => `session:${h}`;
const RL = (k: string) => `rl:${k}`;

/* ------------------------------------------------------------------ */
/* In-memory store: used by tests and local development.               */
/* ------------------------------------------------------------------ */

export class MemoryStore implements Store {
  private pastes = new Map<string, StoredPaste>();
  private counters = new Map<string, { n: number; until: number }>();
  private sessions = new Map<string, number>();
  now: () => number = () => Date.now();

  private live(id: string): StoredPaste | undefined {
    const p = this.pastes.get(id);
    if (p && p.expiresAt <= this.now()) {
      this.pastes.delete(id);
      return undefined;
    }
    return p;
  }

  async createPaste(id: string, paste: StoredPaste): Promise<boolean> {
    if (this.live(id)) return false;
    this.pastes.set(id, { ...paste });
    return true;
  }

  async getMeta(id: string) {
    const p = this.live(id);
    if (!p) return null;
    const { ciphertext: _c, iv: _i, tokenHash: _t, ...meta } = p;
    return meta;
  }

  async openPaste(id: string, tokenHash: string): Promise<OpenResult> {
    const p = this.live(id);
    if (!p) return { status: 'not_found' };
    if (p.tokenHash !== tokenHash) return { status: 'denied' };
    if (p.burn) this.pastes.delete(id);
    return { status: 'ok', ciphertext: p.ciphertext, iv: p.iv, burned: p.burn };
  }

  async deletePaste(id: string) {
    const had = !!this.live(id);
    this.pastes.delete(id);
    return had;
  }

  async listPastes(): Promise<AdminPasteRow[]> {
    const rows: AdminPasteRow[] = [];
    for (const id of [...this.pastes.keys()]) {
      const p = this.live(id);
      if (!p) continue;
      rows.push({ id, createdAt: p.createdAt, expiresAt: p.expiresAt, size: p.ciphertext.length, burn: p.burn, hasPassword: !!p.salt });
    }
    return rows.sort((a, b) => b.createdAt - a.createdAt);
  }

  async hit(key: string, windowSeconds: number) {
    const now = this.now();
    const c = this.counters.get(key);
    if (!c || c.until <= now) {
      this.counters.set(key, { n: 1, until: now + windowSeconds * 1000 });
      return 1;
    }
    c.n += 1;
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
/* ------------------------------------------------------------------ */

// Verify the token hash and burn atomically. KEYS[1]=paste key, KEYS[2]=index, ARGV[1]=token hash, ARGV[2]=id
const OPEN_SCRIPT = `
local th = redis.call('HGET', KEYS[1], 'th')
if not th then return {0} end
if th ~= ARGV[1] then return {-1} end
local c = redis.call('HGET', KEYS[1], 'c')
local iv = redis.call('HGET', KEYS[1], 'iv')
local b = redis.call('HGET', KEYS[1], 'b')
if b == '1' then
  redis.call('DEL', KEYS[1])
  redis.call('ZREM', KEYS[2], ARGV[2])
end
return {1, c, iv, b}
`;

// Create only if absent, with TTL, and index by expiry.
const CREATE_SCRIPT = `
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('HSET', KEYS[1], unpack(ARGV, 3))
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
redis.call('ZADD', KEYS[2], tonumber(ARGV[2]), string.sub(KEYS[1], 7))
return 1
`;

const HIT_SCRIPT = `
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])) end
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

const META_FIELDS = ['b', 'cr', 'ex', 's', 'it'];

export class RedisStore implements Store {
  constructor(private redis: Redis) {}

  async createPaste(id: string, p: StoredPaste, ttlSeconds: number) {
    const fields: (string | number)[] = ['c', p.ciphertext, 'iv', p.iv, 'th', p.tokenHash, 'b', p.burn ? '1' : '0', 'cr', p.createdAt, 'ex', p.expiresAt];
    if (p.salt && p.iterations) fields.push('s', p.salt, 'it', p.iterations);
    const r = await this.redis.eval(CREATE_SCRIPT, [PASTE(id), INDEX], [ttlSeconds, p.expiresAt, ...fields.map(String)]);
    return Number(r) === 1;
  }

  async getMeta(id: string) {
    const h = fieldsOf(META_FIELDS, (await this.redis.hmget(PASTE(id), ...META_FIELDS)) as Raw);
    if (!h || h.cr === null) return null;
    const meta: Omit<StoredPaste, 'ciphertext' | 'iv' | 'tokenHash'> = {
      burn: h.b === '1',
      createdAt: Number(h.cr),
      expiresAt: Number(h.ex),
    };
    if (h.s) {
      meta.salt = h.s;
      meta.iterations = Number(h.it);
    }
    return meta;
  }

  async openPaste(id: string, tokenHash: string): Promise<OpenResult> {
    const r = (await this.redis.eval(OPEN_SCRIPT, [PASTE(id), INDEX], [tokenHash, id])) as unknown[];
    const code = Number(r?.[0]);
    if (code === 0) return { status: 'not_found' };
    if (code === -1) return { status: 'denied' };
    return { status: 'ok', ciphertext: String(r[1]), iv: String(r[2]), burned: String(r[3]) === '1' };
  }

  async deletePaste(id: string) {
    const [n] = await Promise.all([this.redis.del(PASTE(id)), this.redis.zrem(INDEX, id)]);
    return n > 0;
  }

  async listPastes(): Promise<AdminPasteRow[]> {
    await this.redis.zremrangebyscore(INDEX, 0, Date.now());
    const ids = await this.redis.zrange<string[]>(INDEX, 0, 999);
    if (ids.length === 0) return [];
    const p = this.redis.pipeline();
    for (const id of ids) {
      p.hmget(PASTE(id), ...META_FIELDS);
      p.hstrlen(PASTE(id), 'c');
    }
    const res = await p.exec();
    const rows: AdminPasteRow[] = [];
    ids.forEach((id, i) => {
      const h = fieldsOf(META_FIELDS, res[i * 2] as Raw);
      const size = Number(res[i * 2 + 1] ?? 0);
      if (!h || h.cr === null) return;
      rows.push({ id, burn: h.b === '1', createdAt: Number(h.cr), expiresAt: Number(h.ex), hasPassword: !!h.s, size });
    });
    return rows.sort((a, b) => b.createdAt - a.createdAt);
  }

  async hit(key: string, windowSeconds: number) {
    return Number(await this.redis.eval(HIT_SCRIPT, [RL(key)], [windowSeconds]));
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
