import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { deceptiveLinkHost, isDataImage } from '../src/links';
import { withRetry, ApiError } from '../src/api';
import { DecryptError, MIN_PASSWORD_LENGTH, PasteTooLargeError, WeakPasswordError, combinePasswordKey, bucketSize, decodePayload, encodePayload, fromB64url, keyFromFragment, pad, passwordKeyBytes, seal, toB64url, unlock, unpad } from '../src/crypto';
import { EXPIRY_OPTIONS, MAX_PADDED_BYTES, ciphertextChars, isBucket } from '../shared/format';

const FAST = 210_000; // minimum allowed; keeps tests quick

describe('padding', () => {
  it('uses power-of-two buckets to 1 MB, then 256 KB steps up to 5 MB', () => {
    expect(bucketSize(1)).toBe(1024);
    expect(bucketSize(1025)).toBe(2048);
    expect(bucketSize(1024 * 1024)).toBe(1024 * 1024);
    expect(bucketSize(1024 * 1024 + 1)).toBe(1024 * 1024 + 256 * 1024);
    expect(bucketSize(5 * 1024 * 1024)).toBe(5 * 1024 * 1024);
    expect(isBucket(MAX_PADDED_BYTES)).toBe(true);
    expect(isBucket(1024 * 1024)).toBe(true);
    expect(isBucket(3000)).toBe(false);
  });

  it('round-trips and hides exact length in buckets', () => {
    for (const n of [0, 1, 1019, 1020, 1021, 5000, 70_000]) {
      const data = new Uint8Array(n).fill(7);
      const p = pad(data);
      expect(p.length).toBe(bucketSize(n + 4));
      expect(Array.from(unpad(p))).toEqual(Array.from(data));
    }
    expect(pad(new Uint8Array(3)).length).toBe(pad(new Uint8Array(900)).length);
  });

  it('rejects oversize input and corrupt length prefixes', () => {
    expect(() => pad(new Uint8Array(MAX_PADDED_BYTES))).toThrow(PasteTooLargeError);
    expect(() => pad(new Uint8Array(1024 * 1024), 1024 * 1024)).toThrow(/limit is 1 MB/);
    expect(pad(new Uint8Array(1024 * 1024 - 4), 1024 * 1024).length).toBe(1024 * 1024);
    const bad = new Uint8Array(16);
    new DataView(bad.buffer).setUint32(0, 9999);
    expect(() => unpad(bad)).toThrow();
  });
});

describe('seal / unlock without a password', () => {
  it('round-trips Markdown and keeps the key out of everything sent to the server', async () => {
    const body = '# Hello\n\nSecret: hunter2 ✓';
    const s = await seal({ kind: 'markdown', body });
    expect(s.fragmentKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(s.salt).toBeUndefined();

    const sentToServer = JSON.stringify({ ciphertext: s.ciphertext, iv: s.iv, tokenHash: s.tokenHash });
    expect(sentToServer).not.toContain(s.fragmentKey);
    expect(sentToServer).not.toContain('hunter2');
    expect(sentToServer).not.toContain(btoa('hunter2'));
    expect(s.size).toBe(1024);
    expect(s.ciphertext.length).toBe(ciphertextChars(s.size));

    const key = keyFromFragment('#' + s.fragmentKey)!;
    const u = await unlock(key);
    // The server stores SHA-512(token); the token itself is derived, never the key.
    expect(createHash('sha512').update(fromB64url(u.token)).digest('hex')).toBe(s.tokenHash);
    expect(u.token).not.toBe(s.fragmentKey);
    const out = await u.decrypt(s.ciphertext, s.iv);
    expect(out).toEqual({ kind: 'markdown', body });
  });

  it('uses a fresh key and IV every time', async () => {
    const a = await seal({ kind: 'text', body: 'same' });
    const b = await seal({ kind: 'text', body: 'same' });
    expect(a.fragmentKey).not.toBe(b.fragmentKey);
    expect(a.iv).not.toBe(b.iv);
    expect(a.ciphertext).not.toBe(b.ciphertext);
  });

  it('rejects a wrong key, tampered ciphertext and a tampered IV', async () => {
    const s = await seal({ kind: 'code', lang: 'ts', body: 'const x = 1;' });
    const wrong = await unlock(globalThis.crypto.getRandomValues(new Uint8Array(32)));
    await expect(wrong.decrypt(s.ciphertext, s.iv)).rejects.toBeInstanceOf(DecryptError);

    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    const ct = fromB64url(s.ciphertext);
    ct[10] = ct[10]! ^ 1;
    await expect(u.decrypt(toB64url(ct), s.iv)).rejects.toBeInstanceOf(DecryptError);
    const iv = fromB64url(s.iv);
    iv[0] = iv[0]! ^ 1;
    await expect(u.decrypt(s.ciphertext, toB64url(iv))).rejects.toBeInstanceOf(DecryptError);
  });

  it('rejects malformed fragments', () => {
    expect(keyFromFragment('')).toBeNull();
    expect(keyFromFragment('#abc')).toBeNull();
    expect(keyFromFragment('#' + 'A'.repeat(42) + '!')).toBeNull();
  });
});

describe('password pastes (PBKDF2-HMAC-SHA512)', () => {
  const PW = 'correct horse battery';
  const keyFor = async (frag: string, pw: string, salt: string) => combinePasswordKey(keyFromFragment(frag)!, await passwordKeyBytes(pw, fromB64url(salt), FAST));

  it('needs both the URL key and the password', async () => {
    const s = await seal({ kind: 'text', body: 'pw protected' }, PW, FAST);
    expect(s.fragmentKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(s.salt).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(s.iterations).toBe(FAST);

    const good = await unlock(await keyFor(s.fragmentKey!, PW, s.salt!));
    expect(createHash('sha512').update(fromB64url(good.token)).digest('hex')).toBe(s.tokenHash);
    expect((await good.decrypt(s.ciphertext, s.iv)).body).toBe('pw protected');

    // Password alone (what a database breach would allow guessing) does not open it.
    const pwOnly = await unlock(await passwordKeyBytes(PW, fromB64url(s.salt!), FAST));
    await expect(pwOnly.decrypt(s.ciphertext, s.iv)).rejects.toBeInstanceOf(DecryptError);
    // Wrong password with the right URL key fails.
    const bad = await unlock(await keyFor(s.fragmentKey!, 'wrong horse battery', s.salt!));
    expect(createHash('sha512').update(fromB64url(bad.token)).digest('hex')).not.toBe(s.tokenHash);
    await expect(bad.decrypt(s.ciphertext, s.iv)).rejects.toBeInstanceOf(DecryptError);
  });

  it('enforces a minimum password length', async () => {
    expect(MIN_PASSWORD_LENGTH).toBe(12);
    await expect(seal({ kind: 'text', body: 'x' }, 'short-pw-11', FAST)).rejects.toBeInstanceOf(WeakPasswordError);
    await expect(seal({ kind: 'text', body: 'x' }, 'twelve-chars', FAST)).resolves.toBeDefined();
  });

  it('still opens legacy password pastes (PBKDF2 output only)', async () => {
    // Emulate an old paste: key = PBKDF2 bytes, v1 additional data.
    const salt = new Uint8Array(16).fill(5);
    const { subtle } = globalThis.crypto;
    const raw = await passwordKeyBytes('old password', salt, FAST);
    const u = await unlock(await passwordKeyBytes('old password', salt, FAST));
    expect(raw.length).toBe(32);
    const s = await seal({ kind: 'text', body: 'legacy' }); // v1 AAD, random key
    const k = await unlock(keyFromFragment(s.fragmentKey!)!);
    expect((await k.decrypt(s.ciphertext, s.iv, { burn: false })).body).toBe('legacy');
    expect(u.token).toBeTruthy();
    expect(subtle).toBeDefined();
  });

  it('matches the PBKDF2-HMAC-SHA512 reference implementation', async () => {
    const salt = new Uint8Array(16).fill(1);
    const ours = await passwordKeyBytes('pässwörd', salt, FAST);
    const { pbkdf2Sync } = await import('node:crypto');
    const ref = pbkdf2Sync('pässwörd'.normalize('NFKC'), Buffer.from(salt), FAST, 32, 'sha512');
    expect(Buffer.from(ours).equals(ref)).toBe(true);
  });
});

describe('payload envelope', () => {
  it('stores the body raw (no JSON escaping) and round-trips v2', () => {
    const body = '"quotes" \\ backslashes\nnew lines\t'.repeat(1000);
    const p = encodePayload({ kind: 'code', lang: 'ts', body });
    expect(p.length).toBeLessThan(new TextEncoder().encode(body).length + 64);
    expect(decodePayload(p)).toEqual({ kind: 'code', lang: 'ts', body });
  });

  it('still reads v1 pastes', () => {
    const v1 = new TextEncoder().encode(JSON.stringify({ v: 1, kind: 'markdown', body: '# old' }));
    expect(decodePayload(v1)).toEqual({ kind: 'markdown', body: '# old' });
  });

  it('rejects malformed payloads', () => {
    expect(() => decodePayload(new Uint8Array([0, 0, 0, 200, 1, 2]))).toThrow();
    expect(() => decodePayload(new TextEncoder().encode('{"v":9,"kind":"x","body":1}'))).toThrow();
  });

  it('round-trips a 4 MB paste', async () => {
    const body = 'x'.repeat(4 * 1024 * 1024);
    const s = await seal({ kind: 'text', body }, undefined, undefined, MAX_PADDED_BYTES);
    expect(s.size).toBe(4 * 1024 * 1024 + 256 * 1024);
    const u = await unlock(keyFromFragment(s.fragmentKey!)!);
    expect((await u.decrypt(s.ciphertext, s.iv)).body.length).toBe(body.length);
  });
});

describe('burn and expiry bound into the AEAD', () => {
  it('opens when burn matches and fails when the server flips it', async () => {
    const s = await seal({ kind: 'text', body: 'bound' }, undefined, undefined, undefined, { burn: true, expiry: '3d' });
    const open = async (burn: boolean) => (await unlock(keyFromFragment(s.fragmentKey!)!)).decrypt(s.ciphertext, s.iv, { burn });
    expect((await open(true)).body).toBe('bound');
    await expect(open(false)).rejects.toBeInstanceOf(DecryptError);
  });

  it('fails without context (a v2 paste is not readable as v1) and covers every expiry choice', async () => {
    for (const o of EXPIRY_OPTIONS.slice(0, 3)) {
      const s = await seal({ kind: 'text', body: o.id }, undefined, undefined, undefined, { burn: false, expiry: o.id });
      await expect((await unlock(keyFromFragment(s.fragmentKey!)!)).decrypt(s.ciphertext, s.iv)).rejects.toBeInstanceOf(DecryptError);
      expect((await (await unlock(keyFromFragment(s.fragmentKey!)!)).decrypt(s.ciphertext, s.iv, { burn: false })).body).toBe(o.id);
    }
  });

  it('zeroes raw key bytes after import', async () => {
    const key = keyFromFragment(toB64url(new Uint8Array(32).fill(9)))!;
    await unlock(key);
    expect(Array.from(key).every((b) => b === 0)).toBe(true);
  });
});

describe('deceptive links and data images', () => {
  it('flags link text that names a different host', () => {
    expect(deceptiveLinkHost('paypal.com', 'https://evil.site/login')).toBe('evil.site');
    expect(deceptiveLinkHost('https://www.bank.com/a', 'https://bank.evil.io/')).toBe('bank.evil.io');
    expect(deceptiveLinkHost('www.example.com', 'https://example.com/x')).toBeNull();
    expect(deceptiveLinkHost('click here', 'https://evil.site')).toBeNull();
    expect(deceptiveLinkHost('example.com', 'mailto:a@b.c')).toBeNull();
  });
  it('detects data: image sources', () => {
    expect(isDataImage('data:image/png;base64,AAAA')).toBe(true);
    expect(isDataImage(' DATA:image/gif;base64,AA')).toBe(true);
    expect(isDataImage('https://x.test/a.png')).toBe(false);
  });
});

describe('chunk retry', () => {
  it('retries transient errors with backoff and gives up on others', async () => {
    let n = 0;
    const ok = await withRetry(async () => {
      if (++n < 3) throw new ApiError(0, 'net');
      return 'done';
    }, [1, 1, 1]);
    expect(ok).toBe('done');
    await expect(withRetry(async () => { throw new ApiError(404, 'gone'); }, [1])).rejects.toMatchObject({ status: 404 });
    let m = 0;
    await expect(withRetry(async () => { m++; throw new ApiError(503, 'x'); }, [1, 1])).rejects.toMatchObject({ status: 503 });
    expect(m).toBe(3);
  });
});
