#!/usr/bin/env node
// Prints a PBKDF2-HMAC-SHA512 hash for ADMIN_PASSWORD_HASH.
// The password is read from stdin so it never lands in shell history or argv:
//   npm run --silent hash-password < password.txt    (or type it, then Ctrl-D)
import { pbkdf2Sync, randomBytes } from 'node:crypto';

const chunks = [];
for await (const c of process.stdin) chunks.push(c);
const password = Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
if (!password) {
  console.error('No password on stdin.');
  process.exit(1);
}
const iterations = 600_000;
const salt = randomBytes(16);
const hash = pbkdf2Sync(password.normalize('NFKC'), salt, iterations, 64, 'sha512');
process.stdout.write(`pbkdf2-sha512$${iterations}$${salt.toString('base64url')}$${hash.toString('base64url')}\n`);
