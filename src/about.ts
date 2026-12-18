import { h } from './dom';
import { highlightBlocks, renderMarkdownFragment } from './render';

const ABOUT = `# How Cinder works

Cinder encrypts everything in your browser before anything is sent. The server stores scrambled bytes it has no way to read, and forgets them when the paste expires.

## When you create a paste

1. Your browser makes a new random 256-bit key just for this paste.
2. It encrypts the text with **AES-256-GCM**, padded to a size bucket so even the exact length stays private.
3. Only the encrypted result goes to the server.

**Without a password,** the key goes in the link after the \`#\`. Browsers never send that part of a link to a server, so only people you give the full link to can read it.

**With a password,** the link still carries the random key, and the encryption key is derived from both the link key and your password (**PBKDF2-HMAC-SHA512**, 600,000 rounds, then HKDF). Share the password some other way. Someone who steals the server's data still cannot guess the password offline.

## When someone opens it

Their browser rebuilds the key, proves it holds the key with a one-way token (the server keeps only a SHA-512 hash of that token), receives the encrypted bytes, and decrypts them locally. A wrong password or a link-preview bot cannot open the paste or use up a read-once paste.

## Why it holds up against quantum computers

Cinder uses only symmetric encryption. There is no public-key step for a quantum computer to break, and AES-256 keeps about 128-bit strength even against Grover's algorithm, the strongest known quantum attack on it.

## What the server can see

| Visible to the server | Never visible |
| --- | --- |
| When a paste was made and when it expires | The text, its title or language |
| Nothing about where you are | Which paste a page load is for (the ID stays after the #) |
| Whether it burns after reading | The key or the password |
| Whether it has a password | Who wrote it or who reads it |
| A rough size bucket (1 KB, 2 KB, 4 KB…) | |

Requests are rate limited using a keyed hash of the IP address that expires on a short timer. Our hosting providers (Vercel, Upstash in US-East) may keep their own infrastructure logs, including IP addresses. There are no accounts, cookies, analytics or third-party requests.

## Limits worth knowing

- Every paste expires: after 3 hours at the shortest and 6 months at the longest.
- Pastes can be up to 5 MB. When storage is nearly full, new pastes are refused. Nothing is deleted early.
- No app logs: Cinder's code writes no logs and stores no raw IP addresses. Our hosting providers may still log requests. For high-risk use, add Tor or a VPN.
- Anyone who has the full link can read a paste without a password, so share links carefully.
- Like every encrypted web app, Cinder relies on the page code it serves. The code is open source so anyone can check it.
`;

export function renderAbout(main: HTMLElement) {
  const article = h('article', { class: 'markdown about' }, renderMarkdownFragment(ABOUT));
  main.replaceChildren(h('section', { class: 'paste' }, article));
  void highlightBlocks(article);
}
