# Cinder

A simple, zero-knowledge pastebin. Every paste is encrypted in your browser with AES-256-GCM before it's uploaded, so the server only ever stores ciphertext it can't read.

- **Markdown first:** GitHub-flavoured Markdown with tables, task lists, footnotes and fenced code.
- **Syntax highlighting** for 242 languages (Shiki, loaded on demand).
- **Burn after reading:** one view, then the paste is deleted atomically.
- **Optional password,** derived with PBKDF2-HMAC-SHA512. Without a password, the key travels in the link after the `#`, which browsers never send to servers.
- **Expiry** from 3 hours to 6 months. Nothing lives longer than six months.
- **One admin account** that can see paste metadata and delete pastes, but not read them.
- **No accounts, no cookies for visitors, no analytics, no third-party requests.**

The full threat model is in [SECURITY.md](SECURITY.md).

## Stack

- Vite + TypeScript front end (no framework), served as static files.
- Vercel Functions (Node, web `Request`/`Response` handlers) in `api/`, with shared logic in `lib/`.
- Upstash Redis (through the Vercel Marketplace) for ciphertext storage with native TTLs.

```
api/            Vercel function entry points (thin wrappers around lib/handlers.ts)
lib/            Request handlers, Redis + in-memory stores, password and session security
shared/         Wire format, limits and validation shared by browser and server
src/            Browser app: crypto, composer, viewer, admin, Markdown + highlighting
tests/          Vitest unit and API tests
e2e/            Playwright end-to-end tests (run against a production build with real headers)
```

## Develop

```bash
npm install
npm run dev          # http://localhost:5173, API backed by an in-memory store
npm test             # unit + API tests
npm run test:e2e     # browser tests against a production build
```

Without Redis credentials, the API uses an in-memory store (outside production only).

## Deploy (Vercel)

1. Import this repo into Vercel. The framework is detected as Vite, and `vercel.json` holds the headers and routes.
2. Add **Upstash for Redis** from the Vercel Marketplace and connect it to the project. It sets `KV_REST_API_URL` and `KV_REST_API_TOKEN`.
3. Set the environment variables:
   - `ADMIN_PASSWORD_HASH`: run `npm run --silent hash-password` and type the password, then press Ctrl-D. Paste the output as a **sensitive** variable. Never commit the password or its hash.
   - `RATE_LIMIT_SECRET`: 32+ random bytes, for example `openssl rand -base64 32`.
4. Every push to `main` deploys to production, and every other branch gets a preview.

The admin page is at `/admin`.

## Automation

- **CI** (`.github/workflows/ci.yml`) runs typecheck, unit/API tests, Playwright, `npm audit` and Semgrep on every push and pull request.
- **Dependabot** checks npm packages and GitHub Actions weekly and raises security updates immediately. Patch and minor updates merge automatically once CI passes. Major versions wait for review.

## License

MIT
