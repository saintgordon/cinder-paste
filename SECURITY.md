# Security model

Cinder is a zero-knowledge pastebin: the server stores only ciphertext and cannot decrypt it. This document says exactly what that means, what the server can still see, and where the limits are.

## Cryptography

| Purpose | Algorithm | Where |
| --- | --- | --- |
| Content encryption | AES-256-GCM, fresh 256-bit key and 96-bit IV per paste, fixed AAD `cinder/v1` | Browser (WebCrypto) |
| Key without password | 32 random bytes from `crypto.getRandomValues`, carried in the URL fragment | Browser |
| Key from password | PBKDF2-HMAC-SHA512, 16-byte random salt, 600,000 iterations | Browser |
| Key separation | HKDF-SHA512 → encryption key (`cinder/v1/encrypt`) and access token (`cinder/v1/access`) | Browser |
| Access check | Server stores SHA-512(access token); a reader presents the token | Server |
| Admin password | PBKDF2-HMAC-SHA512, 16-byte salt, 600,000 iterations, constant-time compare | Server |
| Admin session | 256-bit random token in a `__Host-` HttpOnly, Secure, SameSite=Strict cookie; server stores SHA-512(token), 1-hour TTL | Server |
| Size hiding | Plaintext length-prefixed and zero-padded to a power-of-two bucket (minimum 1 KiB) | Browser |

**Quantum resistance.** Cinder uses no public-key cryptography, so Shor's algorithm has nothing to attack. Grover's algorithm at best halves the effective strength of AES-256 to about 128 bits, which is NIST's highest post-quantum security category. A post-quantum KEM such as ML-KEM would add nothing here, because no key exchange takes place: the key travels in the link or is derived from a password.

**Why a fast hash is fine for tokens but not for passwords.** Access and session tokens are 256-bit random values, so a single SHA-512 is enough to store them. Human passwords are guessable, so they always go through PBKDF2-HMAC-SHA512.

## What the server stores and sees

Per paste: ciphertext, IV, the token hash, creation and expiry times, the burn flag, and (for password pastes) the PBKDF2 salt and iteration count. From those it can infer whether a paste has a password and its size bucket.

It never receives the plaintext, the content type or language (those are inside the ciphertext), the key, the password or the access token preimage. The URL fragment that holds the key is never sent in requests or `Referer` headers, and pages also set `Referrer-Policy: no-referrer`.

Rate limiting keys requests by an HMAC of the client IP under a server secret (`RATE_LIMIT_SECRET`); those counters expire on their own short timers. The application code writes no logs and stores no raw IPs. There are no analytics, no visitor cookies and no third-party requests.

## Protections

- **Burn after reading** happens in one atomic Redis Lua script that checks the token hash and deletes the paste in the same step, so concurrent readers can't both get it. A wrong password, a link-preview bot or a crawler cannot burn a paste, because the server refuses to release or delete it without the right token. The reader also has to press a button before anything is fetched.
- **Offline guessing** of password pastes is blocked: without the access token the server won't hand out the ciphertext. Online guessing is rate limited (10 failed attempts per paste per client per 15 minutes, 60 opens per client per 10 minutes), and each guess costs 600,000 PBKDF2 iterations in the attacker's own browser.
- **Expiry** is enforced by Redis TTLs. The only accepted choices are 3h, 6h, 12h, 1d, 3d, 7d, 1 month (30 days), 3 months (90 days) and 6 months (180 days). Anything else is rejected.
- **Input validation** uses a strict allowlist schema: unknown fields, malformed base64url, wrong lengths, oversize bodies (over ~700 KB of ciphertext) and out-of-range PBKDF2 parameters are all rejected.
- **Cross-site requests:** every state-changing endpoint requires a same-origin `Origin` header, and the admin cookie is SameSite=Strict.
- **XSS:** Markdown is rendered by markdown-it with raw HTML disabled, then sanitized with DOMPurify into a DOM fragment (no string ever reaches `innerHTML`). Script-capable tags and attributes are forbidden. Links other than http(s) and in-page anchors are stripped. Remote images are replaced with a link, so opening a paste can't leak the reader's IP. Code highlighting builds text nodes and sets colours through CSSOM.
- **Headers:** a strict CSP (`default-src 'none'`, `script-src 'self'`, no inline script or style) with Trusted Types enforced (`require-trusted-types-for 'script'`), HSTS with preload, COOP/COEP/CORP, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, a locked-down Permissions-Policy, `noindex`, and `Cache-Control: no-store` on all API responses.

## Testing

- `npm test` runs unit and API tests (Vitest): crypto round-trips, tamper detection, padding, the PBKDF2 reference vector, the expiry allowlist, size limits, schema rejection, wrong tokens, concurrent burn, rate limits, admin auth and sessions, and Origin checks.
- `npm run test:e2e` runs Playwright against a production build under the real headers: create/read flows, burn, password, an XSS payload suite, tampered keys, admin, and mobile. Network capture asserts that no plaintext or key ever leaves the browser.
- CI also runs `npm audit` and Semgrep on every push.

## Known limits

- **Trust in the served code.** As with every browser-based end-to-end encrypted app, a compromised server or deployment could serve modified JavaScript that leaks keys. Mitigations: the code is open source, the CSP stops injected third-party scripts, and assets have content-hashed names. For the highest-risk material, review the deployed bundle against this repository.
- **Link sharing.** Anyone who has the full link to a paste without a password can read it. Share links over a channel you trust, and use a password for anything sensitive.
- **Metadata and platform logs.** The application writes no logs, but the platforms it runs on do keep their own. Vercel logs function invocations, request paths and client IPs for a short period, and its firewall may log too. Upstash stores the data in US-East (`iad1`). Cinder cannot switch these logs off. If you are at high risk, use Tor or a VPN and do not rely on \"no logs\" as a guarantee.
- **Page loads.** Opening the home page calls `/api/limits`, so a visit is visible to the platform even if no paste is read.
- **Admin.** The admin can delete pastes and see their metadata but can't read them.

## Reporting a vulnerability

Please do not open a public issue. Use the repository's private vulnerability reporting (Security tab, \"Report a vulnerability\") once it is enabled. Until then, email: TODO(owner): add a security contact address.

## Deployment checklist (Vercel)

- Scope `KV_REST_API_URL`, `KV_REST_API_TOKEN`, `ADMIN_PASSWORD_HASH` and `RATE_LIMIT_SECRET` to the **Production** environment only. Never to Preview or Development. Preview builds of branches and Dependabot PRs would otherwise see live secrets.
- Set the project Node.js version to 24.x to match `package.json` and CI.
- Require the CI checks on `main` (branch protection) so auto-merge cannot skip them.
