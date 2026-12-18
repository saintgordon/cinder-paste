import { defineConfig, devices } from '@playwright/test';

// Runs against `vite preview`, which serves the production build with the
// exact headers from vercel.json and the API backed by the in-memory store.
export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  fullyParallel: false,
  workers: 1,
  reporter: process.env.CI ? 'github' : 'list',
  use: { baseURL: 'http://localhost:4174', trace: 'retain-on-failure' },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] }, grepInvert: /@mobile/ },
    { name: 'mobile', use: { ...devices['Pixel 7'] }, grep: /@mobile/ },
  ],
  webServer: {
    command: 'npx vite build && npx vite preview --port 4174 --strictPort --bypass-lock',
    url: 'http://localhost:4174',
    reuseExistingServer: false,
    timeout: 120_000,
    env: {
      // Hash of the throwaway local test password used in e2e/admin.spec.ts.
      ADMIN_PASSWORD_HASH: 'pbkdf2-sha512$210000$ZTJlLWxvY2FsLXNhbHQxMg$GJt2ACKObL_BI0Dzs603jjUj9B_FKURj5ygzJxZIIa9hzsfy4-HZfg3Yn29_W10q0VfBOz-cAxuxYE-5-kbjVQ',
    },
  },
});
