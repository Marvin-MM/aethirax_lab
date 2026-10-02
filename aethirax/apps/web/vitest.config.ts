import { defineConfig } from 'vitest/config';

// Unit tests only (the React Router plugin is not needed here); end-to-end
// tests are Playwright's (e2e/).
export default defineConfig({
  test: {
    include: ['tests/**/*.test.{ts,tsx}'],
    environment: 'node',
    setupFiles: ['./tests/setup.ts'],
  },
  esbuild: { jsx: 'automatic' },
});
