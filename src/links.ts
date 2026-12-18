/** Pure helpers for judging Markdown links. No DOM, so they are easy to test. */

const LOOKS_LIKE_URL = /^(?:https?:\/\/)?(?:[\p{L}\p{N}-]+\.)+[\p{L}]{2,}(?::\d+)?(?:[/?#]\S*)?$/u;

function bareHost(h: string): string {
  return h.toLowerCase().replace(/^www\./, '');
}

/**
 * If the visible link text looks like a URL or domain whose host differs from
 * the real target, return the real target host; otherwise null.
 */
export function deceptiveLinkHost(text: string, href: string): string | null {
  let target: URL;
  try {
    target = new URL(href);
  } catch {
    return null;
  }
  if (target.protocol !== 'https:' && target.protocol !== 'http:') return null;
  const shown = text.trim();
  if (!LOOKS_LIKE_URL.test(shown)) return null;
  let shownHost: string;
  try {
    shownHost = new URL(/^https?:\/\//i.test(shown) ? shown : `https://${shown}`).hostname;
  } catch {
    return null;
  }
  return bareHost(shownHost) === bareHost(target.hostname) ? null : target.hostname;
}

/** True for an embedded data: image source (a possible base64 bomb). */
export function isDataImage(src: string): boolean {
  return /^\s*data:/i.test(src);
}
