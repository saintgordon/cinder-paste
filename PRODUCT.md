# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Vite + TypeScript (vanilla DOM, no framework) front end; Vercel Functions (Node) API; Upstash Redis storage via the Vercel Marketplace. Code on GitHub (public repo `cinder-paste`), deployed to Vercel from `main`.

## Users

Anyone, mixed use: technical and non-technical people sharing notes, Markdown documents, code, logs or a one-time secret with someone else. They arrive to do one thing quickly (write, share a link) or to read something someone sent them. One admin (the owner) moderates; there are no other accounts.

## Product Purpose

Cinder is a simple pastebin where every paste is end-to-end encrypted in the browser and the server is zero-knowledge: it only ever stores ciphertext it cannot read. Success is a sender writing Markdown or code, setting how long it lives, and getting a link in seconds, and a reader opening it and seeing it rendered cleanly, with the confidence that nobody in between could read it.

## Positioning

Encryption is the whole design, not a setting: AES-256-GCM with per-paste random keys (quantum-resistant symmetric crypto with no public-key step), keys kept in the URL fragment or derived from a password with PBKDF2-HMAC-SHA512, and a key-derived access token so the server cannot even hand ciphertext to someone without the key, and bots cannot burn a paste.

## Operating Context

Links are pasted into chat, email and tickets. Readers open them on whatever device they have, often a phone. Senders write in the browser, often pasting text from an editor or terminal.

## Capabilities and Constraints

- Paste types: Markdown (primary, GFM), code with syntax highlighting for ~230 languages, plain text. Text only, no file uploads.
- Expiry choices: 3 hours, 6 hours, 12 hours, 1 day, 3 days, 7 days, 1 month, 3 months, 6 months. Six months is the hard maximum.
- Burn after reading (one view, then deleted atomically).
- Optional password; without one, the decryption key travels in the URL fragment.
- One admin account (password hashed with PBKDF2-HMAC-SHA512); the admin can see paste metadata and delete pastes but cannot read them.
- No analytics, no visitor cookies, no third-party requests.
- Max paste size ~1 MB of ciphertext.

## Brand Commitments

Name: Cinder. The user asked for the site to be simple.

## Evidence on Hand

No testimonials, users, audits or press. Do not claim certifications, third-party audits or user counts.

## Product Principles

- Simple first: one screen to write, one to read.
- Never overclaim security; say exactly what the server can and cannot see.
- Markdown reading quality matters most.
- Privacy by default: nothing leaves the browser unencrypted, nothing tracks.

## Accessibility & Inclusion

WCAG 2.2 AA: keyboard operable, visible focus, sufficient contrast, reduced-motion respected, works on mobile.
