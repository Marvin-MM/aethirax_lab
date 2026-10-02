/**
 * Accessibility (§18): axe (WCAG 2.2 A/AA) on every page with zero serious or
 * critical violations. Interaction steps are checked inside the flow specs;
 * this covers the remaining pages.
 */
import { expect, expectAccessible, ORIGIN, signUpThroughMock, test, uniqueEmail } from './support';

const PUBLIC_PAGES = ['/login', '/forgot-password', '/reset-password', '/recover', '/recover/cancel', '/security/report', '/security/email-revert', '/logged-out', '/error', '/no-such-page'];

test('public pages', async ({ page }) => {
  for (const path of PUBLIC_PAGES) {
    await page.goto(path);
    await expectAccessible(page);
  }
});

test('signup page and every account portal page', async ({ page }) => {
  await page.goto('/login');
  await page.getByRole('link', { name: 'Create an account' }).click();
  await page.waitForURL(/\/signup\?interaction=/);
  await expectAccessible(page);

  await signUpThroughMock(page, uniqueEmail('a11y'));
  for (const path of ['/account', '/account/profile', '/account/security', '/account/sessions', '/account/apps', '/account/activity', '/account/delete', '/step-up?return_to=/account/security']) {
    await page.goto(`${ORIGIN}${path}`);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    await expectAccessible(page);
  }
});

test('logout confirmation (RP-initiated logout without id_token_hint)', async ({ page }) => {
  await signUpThroughMock(page, uniqueEmail('a11y-logout'));
  const state = JSON.parse((await import('node:fs')).readFileSync(new URL('./.stack/state.json', import.meta.url), 'utf8')) as { clientId: string };
  await page.goto(`${ORIGIN}/oauth/end_session?client_id=${encodeURIComponent(state.clientId)}&post_logout_redirect_uri=${encodeURIComponent('http://localhost:4100/logged-out')}`);
  await page.waitForURL(/\/logout\?interaction=/);
  await expectAccessible(page);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(/localhost:4100\/logged-out/);
});
