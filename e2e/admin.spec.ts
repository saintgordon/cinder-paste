import { expect, test } from '@playwright/test';

// Throwaway password for the local test server only (its hash is in playwright.config.ts).
// Production reads ADMIN_PASSWORD_HASH from a Vercel secret.
const LOCAL_TEST_PASSWORD = 'e2e-local-admin-password';

test('admin can sign in, see metadata only, remove a paste, and sign out', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Paste content').fill('admin-visible? no: only ciphertext');
  await page.getByRole('button', { name: 'Create paste' }).click();
  const link = await page.getByLabel('Paste link').inputValue();
  const id = new URL(link).hash.slice(1).split('.')[0]!;

  await page.goto('/admin');
  await page.getByLabel('Admin password').fill('not-the-password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('alert')).toContainText('Wrong password');

  await page.getByLabel('Admin password').fill(LOCAL_TEST_PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Stored pastes' })).toBeVisible();
  const row = page.getByRole('row').filter({ hasText: id });
  await expect(row).toBeVisible();
  await expect(page.locator('body')).not.toContainText('only ciphertext');

  // Session cookie is HttpOnly: page script cannot read it.
  expect(await page.evaluate(() => document.cookie)).toBe('');

  await row.getByRole('button', { name: `Remove paste ${id}` }).click();
  await row.getByRole('button', { name: `Remove paste ${id}` }).click();
  await expect(page.getByRole('row').filter({ hasText: id })).toHaveCount(0);

  await page.goto(link);
  await expect(page.getByText('does not exist, has expired, or was already read')).toBeVisible();

  await page.goto('/admin');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByLabel('Admin password')).toBeVisible();
  await page.reload();
  await expect(page.getByLabel('Admin password')).toBeVisible();
});
