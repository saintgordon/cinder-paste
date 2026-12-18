import { describe, expect, it } from 'vitest';
import { RedisStore, fieldsOf } from '../lib/store';

describe('fieldsOf', () => {
  it('reads HMGET results as arrays (deserialization off) and objects (on)', () => {
    const names = ['b', 'cr', 'ex', 's', 'it'];
    expect(fieldsOf(names, ['1', '10', '20', null, null])).toEqual({ b: '1', cr: '10', ex: '20', s: null, it: null });
    expect(fieldsOf(names, { b: 0, cr: 10, ex: 20, s: 'salt', it: 210000 })).toEqual({ b: '0', cr: '10', ex: '20', s: 'salt', it: '210000' });
    expect(fieldsOf(names, null)).toBeNull();
  });
});

describe('RedisStore with an array-returning client', () => {
  // Minimal stand-in for @upstash/redis with automaticDeserialization: false.
  const hash = new Map<string, Record<string, string>>();
  const fake = {
    async eval(script: string, keys: string[], args: (string | number)[]) {
      if (script.includes("redis.call('EXISTS'")) {
        const fields: Record<string, string> = {};
        const rest = args.slice(2).map(String);
        for (let i = 0; i < rest.length; i += 2) fields[rest[i]!] = rest[i + 1]!;
        hash.set(keys[0]!, fields);
        return 1;
      }
      return 0;
    },
    async hmget(key: string, ...fields: string[]) {
      const h = hash.get(key);
      return fields.map((f) => h?.[f] ?? null);
    },
  };

  it('finds a paste it just created', async () => {
    const store = new RedisStore(fake as never);
    const now = Date.now();
    expect(await store.createPaste('A'.repeat(22), { ciphertext: 'c', iv: 'i', tokenHash: 't', burn: true, createdAt: now, expiresAt: now + 1000, salt: 's'.repeat(22), iterations: 210000 }, 1)).toBe(true);
    expect(await store.getMeta('A'.repeat(22))).toEqual({ burn: true, createdAt: now, expiresAt: now + 1000, salt: 's'.repeat(22), iterations: 210000 });
    expect(await store.getMeta('B'.repeat(22))).toBeNull();
  });
});
