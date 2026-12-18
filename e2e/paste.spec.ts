import { expect, test, type Page } from '@playwright/test';

const SECRET = 'TOP-SECRET-PLAINTEXT-7c1f';

async function fill(page: Page, text: string) {
  const area = page.getByLabel('Paste content');
  await area.fill(text);
}

async function create(page: Page, opts: { kind?: 'Markdown' | 'Code' | 'Text'; text: string; burn?: boolean; password?: string; expiry?: string; lang?: string }) {
  await page.goto('/');
  if (opts.kind && opts.kind !== 'Markdown') await page.getByRole('radio', { name: opts.kind }).click();
  if (opts.lang) await page.getByLabel('Language').selectOption(opts.lang);
  await fill(page, opts.text);
  if (opts.expiry) await page.getByLabel('Expires in').selectOption({ label: opts.expiry });
  if (opts.burn) await page.getByRole('switch', { name: 'Burn after reading' }).click();
  if (opts.password) await page.getByLabel('Password', { exact: true }).fill(opts.password);
  await page.getByRole('button', { name: 'Create paste' }).click();
  await expect(page.getByRole('heading', { name: 'Your paste is ready' })).toBeVisible();
  return page.getByLabel('Paste link').inputValue();
}

test('a page load sets the production security headers', async ({ page }) => {
  const res = await page.goto('/');
  const h = res!.headers();
  expect(h['content-security-policy']).toContain("default-src 'none'");
  expect(h['content-security-policy']).toContain("require-trusted-types-for 'script'");
  expect(h['content-security-policy']).toContain("frame-ancestors 'none'");
  expect(h['referrer-policy']).toBe('no-referrer');
  expect(h['x-content-type-options']).toBe('nosniff');
  expect(h['strict-transport-security']).toContain('max-age=63072000');
  expect(h['cross-origin-opener-policy']).toBe('same-origin');
});

test('create and read a Markdown paste; plaintext and key never leave the browser', async ({ page }) => {
  const sent: string[] = [];
  const urls: string[] = [];
  page.on('request', (r) => {
    urls.push(r.url());
    const body = r.postData();
    if (body) sent.push(body);
    const ref = r.headers()['referer'];
    if (ref) sent.push(ref);
  });
  const errors: string[] = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));

  const link = await create(page, { text: `# Heading\n\n**bold** ${SECRET}\n\n\`\`\`python\ndef hi():\n    return 42\n\`\`\`\n` });
  const [id, key] = new URL(link).hash.slice(1).split('.') as [string, string];
  expect(new URL(link).pathname).toBe('/p');
  expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);
  expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);

  await page.goto(link);
  await expect(page.getByRole('heading', { name: 'Heading' })).toBeVisible();
  await expect(page.locator('article strong')).toHaveText('bold');
  // Python got highlighted: coloured token spans exist.
  await expect(page.locator('article pre code span.line span').first()).toBeVisible();
  await expect(page.locator('article pre')).toHaveAttribute('data-lang', 'Python');

  for (const s of [...sent, ...urls]) {
    expect(s).not.toContain(SECRET);
    expect(s).not.toContain(key);
  }
  // The paste ID travels only in request bodies, never in a URL a log could record.
  for (const u of urls) expect(u).not.toContain(id);
  expect(errors).toEqual([]);
});

test('burn after reading: one view, then gone', async ({ page, context }) => {
  const link = await create(page, { text: SECRET, burn: true, kind: 'Text' });
  await page.goto(link);
  // Nothing is fetched until the reader confirms.
  await expect(page.getByRole('heading', { name: 'This paste can be read once' })).toBeVisible();
  await page.getByRole('button', { name: 'Open and delete' }).click();
  await expect(page.locator('pre.plain')).toHaveText(SECRET);
  await expect(page.getByText('Deleted from the server')).toBeVisible();
  expect(page.url()).not.toContain('#'); // key removed from the address bar

  const second = await context.newPage();
  await second.goto(link);
  await expect(second.getByText('does not exist, has expired, or was already read')).toBeVisible();
});

test('password paste: wrong password does not burn it, right one opens it', async ({ page }) => {
  const link = await create(page, { text: SECRET, burn: true, password: 'blue-otter-42-paper', kind: 'Text' });
  expect(new URL(link).hash).toMatch(/^#[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/);
  await page.goto(link);
  await page.getByLabel('Password', { exact: true }).fill('wrong-password');
  await page.getByRole('button', { name: 'Unlock and delete' }).click();
  await expect(page.getByRole('alert')).toContainText('Wrong password');
  await page.getByLabel('Password', { exact: true }).fill('blue-otter-42-paper');
  await page.getByRole('button', { name: 'Unlock and delete' }).click();
  await expect(page.locator('pre.plain')).toHaveText(SECRET);
});

test('code paste with syntax highlighting and line numbers', async ({ page }) => {
  const link = await create(page, { kind: 'Code', lang: 'rust', text: 'fn main() {\n    println!("hi");\n}\n' });
  await page.goto(link);
  await expect(page.locator('.status-items li').first()).toHaveText('Rust');
  await expect(page.locator('.code-frame .gutter')).toContainText('1\n2\n3');
  await expect(page.locator('.code-view code span.line span').first()).toBeVisible();
});

test('hostile Markdown is neutralised', async ({ page }) => {
  let dialogs = 0;
  page.on('dialog', async (d) => {
    dialogs++;
    await d.dismiss();
  });
  const payload = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(2)>',
    '[click](javascript:alert(3))',
    '[data](data:text/html;base64,PHNjcmlwdD5hbGVydCg0KTwvc2NyaXB0Pg==)',
    '<svg onload=alert(5)></svg>',
    '<iframe src="https://example.com"></iframe>',
    '![x](https://attacker.example/track.png)',
    '<a href="javascript:alert(6)">a</a>',
    '[vb](vbscript:msgbox(7))',
    '<details open ontoggle=alert(8)>',
    '```html\n<script>alert(9)</script>\n```',
  ].join('\n\n');
  const link = await create(page, { text: payload });
  await page.goto(link);
  await expect(page.locator('article')).toBeVisible();
  await page.waitForTimeout(500);
  const counts = await page.evaluate(() => ({
    scripts: document.querySelectorAll('article script, article iframe, article svg, article details').length,
    handlers: Array.from(document.querySelectorAll('article *')).filter((e) => Array.from(e.attributes).some((a) => a.name.startsWith('on'))).length,
    badLinks: Array.from(document.querySelectorAll('article a')).filter((a) => /^(javascript|data|vbscript):/i.test(a.getAttribute('href') ?? '')).length,
    imgs: document.querySelectorAll('article img').length,
  }));
  expect(counts).toEqual({ scripts: 0, handlers: 0, badLinks: 0, imgs: 0 });
  expect(dialogs).toBe(0);
});

test('a link without its key explains what is wrong', async ({ page }) => {
  const link = await create(page, { text: 'hello' });
  await page.goto(link.split('.').slice(0, -1).join('.'));
  await expect(page.getByRole('heading', { name: 'This link is incomplete' })).toBeVisible();
});

test('a tampered key is refused and does not reveal the paste', async ({ page }) => {
  const link = await create(page, { text: SECRET });
  const cut = link.lastIndexOf('.');
  const key = link.slice(cut + 1);
  const bad = (key[0] === 'A' ? 'B' : 'A') + key.slice(1);
  await page.goto(`${link.slice(0, cut)}.${bad}`);
  await expect(page.getByRole('heading', { name: 'This link does not open this paste' })).toBeVisible();
  await expect(page.locator('body')).not.toContainText(SECRET);
});

test('every expiry choice from 3 hours to 6 months is offered, and nothing longer', async ({ page }) => {
  await page.goto('/');
  const labels = await page.getByLabel('Expires in').locator('option').allTextContents();
  expect(labels).toEqual(['3 hours', '6 hours', '12 hours', '1 day', '3 days', '7 days', '1 month', '3 months', '6 months']);
});

test('works on a phone @mobile', async ({ page }) => {
  const link = await create(page, { text: '# Phone\n\nReadable on mobile.' });
  await page.goto(link);
  await expect(page.getByRole('heading', { name: 'Phone' })).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
  expect(overflow).toBe(false);
});

test('a 2 MB paste is accepted and opens intact', async ({ page }) => {
  const big = 'x'.repeat(2 * 1024 * 1024);
  const link = await create(page, { text: big, kind: 'Text' });
  await page.goto(link);
  await expect(page.locator('pre.plain')).toBeVisible({ timeout: 30_000 });
  expect(await page.locator('pre.plain').evaluate((el) => el.textContent!.length)).toBe(big.length);
});

test('in-page anchors do not reload or destroy a burn paste', async ({ page }) => {
  const link = await create(page, { kind: 'Markdown', text: 'Note[^1]\n\n[^1]: the footnote', burn: true });
  await page.goto(link);
  await page.getByRole('button', { name: 'Open and delete' }).click();
  await expect(page.locator('article.markdown')).toContainText('the footnote');
  await page.locator('.footnote-ref a').first().click();
  await page.locator('a.footnote-backref').first().click();
  await page.getByRole('link', { name: 'Skip to content' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('article.markdown')).toContainText('the footnote');
});
