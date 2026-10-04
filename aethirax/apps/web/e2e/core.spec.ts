/**
 * Core flows (§18), in the JavaScript and the no-JavaScript projects:
 * signup → e-mail verification → tokens at the product → Account API →
 * revocation with back-channel logout; sign-in; RP-initiated logout;
 * password reset.
 */
import { expect, expectAccessible, fillPasswordLogin, MOCK, NEW_PASSWORD, ORIGIN, signInThroughMock, signUpThroughMock, sixDigitCode, test, uniqueEmail, waitForMail } from './support';

test.describe('core flows', () => {
  test('signup through a product, Account API, revoke the session from the portal → back-channel logout', async ({ page }) => {
    const email = uniqueEmail('core-signup');
    await signUpThroughMock(page, email);
    await expect(page.locator('#email')).toHaveText(email);
    const sid = (await page.locator('#sid').textContent())!.trim();
    expect(sid).not.toBe('');

    // The product reads the user's sessions with its access token (Account API).
    await page.getByRole('link', { name: 'My Aethirax sessions' }).click();
    await expect(page.locator('#session-count')).toHaveText('1');

    // In the hosted portal (same browser, SSO session), sign that session out.
    await page.goto(`${ORIGIN}/account/sessions`);
    await expectAccessible(page);
    const before = Date.now();
    // A confirmation step (a <details> disclosure: works with and without JavaScript).
    await page.locator('main summary', { hasText: 'Sign out here' }).click();
    await expect(page.getByText('Sign out on this device? You will need to sign in again.')).toBeVisible();
    await page.getByRole('button', { name: 'Sign out here' }).click();
    await page.waitForURL(/\/logged-out/);

    // The product received a back-channel logout and ended its own session.
    await expect.poll(async () => {
      const events = (await (await fetch(`${MOCK}/test/backchannel-events`)).json()) as { sid: string; receivedAt: string }[];
      return events.some((e) => e.sid === sid && Date.parse(e.receivedAt) >= before - 1000);
    }, { timeout: 20_000 }).toBe(true);
    await page.goto(MOCK);
    await expect(page.locator('#status')).toHaveText('Signed out');
  });

  test('sign-in at a product, then RP-initiated logout ends the Aethirax session too', async ({ page, browser }, testInfo) => {
    const email = uniqueEmail('core-signin');
    await signUpThroughMock(page, email);
    // A fresh browser: real password sign-in.
    const context = await browser.newContext({ javaScriptEnabled: testInfo.project.use.javaScriptEnabled ?? true });
    const fresh = await context.newPage();
    await signInThroughMock(fresh, email);
    await fresh.getByRole('link', { name: 'Sign out' }).click();
    await fresh.waitForURL(new RegExp(`^${MOCK}/logged-out`));
    await fresh.goto(`${ORIGIN}/account`);
    await fresh.waitForURL(/\/login\?/);
    await context.close();
  });

  test('wrong password is generic; forgotten password is reset with an e-mailed code', async ({ page }) => {
    const email = uniqueEmail('core-reset');
    await signUpThroughMock(page, email);
    await page.context().clearCookies();

    await page.goto('/login');
    await fillPasswordLogin(page, email, 'not the password at all');
    await expect(page.getByRole('alert').first()).toContainText('The e-mail address or password is incorrect.');
    await expectAccessible(page);

    await page.getByRole('link', { name: 'Forgot password?' }).click();
    // Client-side navigation keeps the sign-in page (which has its own e-mail
    // field) on screen until the next route's loader returns.
    await expect(page.getByRole('heading', { level: 1, name: 'Reset your password' })).toBeVisible();
    await page.getByLabel('E-mail address').fill(email);
    const since = Date.now();
    await page.getByRole('button', { name: 'Send code' }).click();
    await expect(page.getByText('If that address belongs to an account')).toBeVisible();
    const mail = await waitForMail(email, { since, subject: /Password reset code/ });
    await page.getByLabel('6-digit code').fill(sixDigitCode(mail.text));
    await page.getByLabel('New password').fill(NEW_PASSWORD);
    await page.getByRole('button', { name: 'Change password' }).click();
    await page.waitForURL(/\/login\?/);
    await expect(page.getByText('Your password was changed.')).toBeVisible();

    await fillPasswordLogin(page, email, NEW_PASSWORD);
    await page.waitForURL(/\/account$/);
    await expect(page.getByRole('heading', { level: 1 })).toContainText('Hello, Ada');
  });

  test('the portal requires a session and returns to the page asked for', async ({ page }) => {
    const email = uniqueEmail('core-portal');
    await signUpThroughMock(page, email);
    await page.context().clearCookies();
    await page.goto('/account/profile');
    await page.waitForURL(/\/login\?interaction=/);
    await fillPasswordLogin(page, email);
    await page.waitForURL(/\/account\/profile$/);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Profile');
  });
});
