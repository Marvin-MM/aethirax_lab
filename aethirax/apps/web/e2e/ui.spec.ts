/**
 * Hosted UI behaviour (§17.5, §17.6): social options with provider marks on
 * sign-in and sign-up, the password visibility toggle, brand assets,
 * responsive portal navigation and confirmations for destructive actions.
 * Runs with and without JavaScript; JavaScript-only enhancements are checked
 * in the JavaScript project.
 */
import { expect, expectAccessible, MOCK, ORIGIN, signUpThroughMock, test, uniqueEmail } from './support';

const jsEnabled = () => test.info().project.use.javaScriptEnabled !== false;

test('sign-in and sign-up offer Google and GitHub with their marks; a provider button leaves for the provider', async ({ page }) => {
  await page.route(/accounts\.google\.com|github\.com\/login/, (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<title>provider</title>' }));
  await page.goto('/login');
  await page.waitForURL(/\/login\?interaction=/);
  for (const provider of ['Google', 'GitHub']) {
    const button = page.getByRole('button', { name: `Continue with ${provider}` });
    await expect(button).toBeVisible();
    await expect(button.locator('svg')).toHaveAttribute('aria-hidden', 'true');
  }

  await page.getByRole('link', { name: 'Create an account' }).click();
  await page.waitForURL(/\/signup\?interaction=/);
  await expect(page.getByRole('button', { name: 'Continue with Google' })).toBeVisible();
  await expect(page.getByRole('separator', { name: 'or sign up with e-mail' })).toBeAttached();
  await expectAccessible(page);

  // Signing up with a provider goes to the provider (PKCE + state from the server).
  await page.getByRole('button', { name: 'Continue with GitHub' }).click();
  await page.waitForURL(/github\.com\/login\/oauth\/authorize/);
  const url = new URL(page.url());
  expect(url.searchParams.get('state')).toBeTruthy();
  expect(url.searchParams.get('code_challenge_method')).toBe('S256');
});

test('password fields can be revealed (JavaScript) and stay plain password inputs without it', async ({ page }) => {
  await page.goto('/login');
  await page.waitForURL(/\/login\?interaction=/);
  const password = page.getByLabel('Password', { exact: true });
  await expect(password).toHaveAttribute('type', 'password');
  const toggle = page.getByRole('button', { name: 'Show password' });
  if (!jsEnabled()) {
    await expect(toggle).toHaveCount(0);
    return;
  }
  await password.fill('visible secret');
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-pressed', 'true');
  await expect(password).toHaveAttribute('type', 'text');
  await expect(password).toHaveAttribute('spellcheck', 'false');
  await toggle.click();
  await expect(password).toHaveAttribute('type', 'password');
});

test('brand: logo, icons and manifest', async ({ page, request }) => {
  await page.goto('/login');
  await expect(page.getByRole('img', { name: 'Aethirax' }).first()).toBeVisible();
  for (const href of ['/brand/favicon.ico', '/brand/icon-32.png', '/brand/apple-touch-icon.png', '/site.webmanifest']) {
    await expect(page.locator(`head link[href="${href}"]`)).toHaveCount(1);
    expect((await request.get(href)).status(), href).toBe(200);
  }
  const manifest = (await (await request.get('/site.webmanifest')).json()) as { icons: { src: string; purpose: string }[] };
  expect(manifest.icons.map((i) => i.purpose)).toContain('maskable');
  for (const icon of manifest.icons) expect((await request.get(icon.src)).status(), icon.src).toBe(200);
});

test('portal: menu on small screens, sticky sidebar on large ones, no horizontal scrolling', async ({ page }) => {
  await signUpThroughMock(page, uniqueEmail('ui-layout'));

  // Small screen: the sidebar is replaced by a menu in the top bar.
  await page.setViewportSize({ width: 320, height: 720 });
  for (const path of ['/account', '/account/security', '/account/sessions', '/account/apps', '/account/activity', '/account/delete', '/account/profile']) {
    await page.goto(`${ORIGIN}${path}`);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, `horizontal overflow on ${path}`).toBeLessThanOrEqual(0);
  }
  const menu = page.locator('header summary');
  await expect(menu).toContainText('Profile');
  await expect(page.locator('aside')).toBeHidden();
  await menu.click();
  await page.getByRole('navigation', { name: 'Account' }).getByRole('link', { name: 'Security' }).click();
  await page.waitForURL(/\/account\/security$/);
  await expect(page.locator('header summary')).toContainText('Security');
  if (jsEnabled()) await expect(page.locator('header details')).not.toHaveAttribute('open', '');
  await expectAccessible(page);

  // Large screen: the sidebar stays in view while the page scrolls.
  await page.setViewportSize({ width: 1280, height: 600 });
  await page.goto(`${ORIGIN}/account/security`);
  await expect(page.locator('header summary')).toBeHidden();
  const sidebar = page.locator('aside > div');
  await expect(sidebar).toHaveCSS('position', 'sticky');
  await page.mouse.wheel(0, 1500);
  await expect(page.locator('aside').getByRole('link', { name: 'Overview' })).toBeInViewport();
});

test('destructive actions ask for confirmation first', async ({ page }) => {
  await signUpThroughMock(page, uniqueEmail('ui-confirm'));
  await page.goto(`${ORIGIN}/account/apps`);
  const trigger = page.locator('main summary[aria-label^="Remove access for"]');
  await expect(trigger).toHaveCount(1);
  const confirm = page.getByRole('button', { name: 'Remove access' });
  await expect(confirm).toBeHidden();

  await trigger.click();
  await expect(page.getByText(/^Remove access for .+\? It will ask you to sign in again/)).toBeVisible();
  if (jsEnabled()) {
    // Cancel and Escape close it without doing anything; focus returns to the trigger.
    await page.getByRole('button', { name: 'Cancel' }).click();
    await expect(confirm).toBeHidden();
    await expect(trigger).toBeFocused();
    await trigger.click();
    await page.keyboard.press('Escape');
    await expect(confirm).toBeHidden();
    await trigger.click();
  }
  await expectAccessible(page);
  await confirm.click();
  await expect(page.getByText('Access removed. The app will ask you to sign in again.')).toBeVisible();
  await expect(page.getByText('No apps are connected.')).toBeVisible();

  // The product's session was ended by the revocation's back-channel logout.
  await expect.poll(async () => {
    await page.goto(MOCK);
    return page.locator('#status').textContent();
  }, { timeout: 20_000 }).toBe('Signed out');
});
