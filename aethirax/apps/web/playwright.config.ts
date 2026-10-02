import { defineConfig, devices } from '@playwright/test';

/**
 * End-to-end tests (Phase 13) through the reverse proxy, against the stack
 * in e2e/stack.ts. Core flows run twice: with JavaScript, and without it
 * (progressive enhancement, §17.6). Passkey ceremonies need JavaScript and
 * Chromium's virtual WebAuthn authenticator.
 */
export default defineConfig({
  testDir: './e2e',
  timeout: 90_000,
  expect: { timeout: 15_000 },
  fullyParallel: true,
  workers: process.env['CI'] ? 2 : 3,
  retries: process.env['CI'] ? 1 : 0,
  reporter: process.env['CI'] ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: 'http://localhost:8080',
    trace: 'retain-on-failure',
    locale: 'en-GB',
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] }, testIgnore: [/terms\.spec\.ts/] },
    {
      name: 'no-js',
      use: { ...devices['Desktop Chrome'], javaScriptEnabled: false },
      testIgnore: [/passkeys\.spec\.ts/, /terms\.spec\.ts/, /a11y\.spec\.ts/],
    },
    // Publishes a new terms version (affects every account): runs last.
    { name: 'terms', use: { ...devices['Desktop Chrome'] }, testMatch: /terms\.spec\.ts/, dependencies: ['chromium', 'no-js'] },
  ],
  webServer: {
    command: 'bun e2e/stack.ts',
    url: 'http://localhost:8080/healthz',
    reuseExistingServer: !process.env['CI'],
    timeout: 180_000,
    stdout: 'pipe',
    // SIGTERM (not the default SIGKILL) so e2e/stack.ts stops its children and the proxy container.
    gracefulShutdown: { signal: 'SIGTERM', timeout: 20_000 },
  },
});
