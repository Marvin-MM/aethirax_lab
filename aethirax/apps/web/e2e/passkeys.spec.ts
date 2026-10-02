/**
 * Passkeys (§18) with Chromium's virtual WebAuthn authenticator: registration
 * in the portal, then usernameless sign-in. JavaScript only (WebAuthn).
 */
import { expect, expectAccessible, ORIGIN, signUpThroughMock, test, uniqueEmail } from './support';

test('register a passkey, sign out, sign back in with it (no username)', async ({ page }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });

  const email = uniqueEmail('passkey');
  await signUpThroughMock(page, email);
  await page.goto(`${ORIGIN}/account/security`);
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await expect(page.getByText('Passkey added.')).toBeVisible();
  await expect(page.getByRole('button', { name: /^Remove passkey/ })).toHaveCount(1);
  await expectAccessible(page);

  // Sign out of Aethirax, then sign in with the passkey alone.
  await page.goto(`${ORIGIN}/account`);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(/\/logged-out/);
  await page.goto('/login');
  await page.waitForURL(/\/login\?interaction=/);
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
  await page.waitForURL(/\/account$/);
  await expect(page.getByRole('heading', { level: 1 })).toContainText('Hello');
});
