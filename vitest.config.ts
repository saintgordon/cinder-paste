import { defineConfig } from 'vitest/config';

// Kept apart from vite.config.ts so the local dev-server plugin (and its
// relaxed http-only cookie settings) never loads during tests.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 30_000,
  },
});
