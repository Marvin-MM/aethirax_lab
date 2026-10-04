/**
 * Two-step verification (§18): TOTP enrolment in the portal, MFA at sign-in
 * (recovery code), and step-up requested by a product with acr_values.
 */
import { expect, expectAccessible, fillPasswordLogin, MOCK, nextTotp, ORIGIN, signUpThroughMock, submitAndLeave, test, totp, uniqueEmail } from './support';

test('TOTP enrolment, step-up via acr_values, MFA at the next sign-in', async ({ page, browser }, testInfo) => {
  const email = uniqueEmail('mfa');
  await signUpThroughMock(page, email);

  // Enrol an authenticator app (the fresh sign-in counts as a recent step-up).
  await page.goto(`${ORIGIN}/account/security`);
  await expectAccessible(page);
  await page.getByRole('button', { name: 'Set up authenticator app' }).click();
  const secret = (await page.locator('#totp-secret').textContent())!.trim();
  await expect(page.getByRole('img', { name: /QR code/ })).toBeVisible();
  await page.getByLabel('Code from the app').fill(totp(secret));
  await page.getByRole('button', { name: 'Turn on' }).click();
  await expect(page.getByText('Authenticator app turned on.')).toBeVisible();
  const firstCodes = (await page.locator('#new-recovery-codes li').allTextContents()).map((c) => c.trim());
  expect(firstCodes.length).toBeGreaterThan(0);
  if (testInfo.project.use.javaScriptEnabled !== false) {
    await expect(page.getByRole('button', { name: 'Copy codes' })).toBeVisible();
    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download' }).click();
    expect((await download).suggestedFilename()).toBe('aethirax-recovery-codes.txt');
  }
  await expectAccessible(page);

  // Regenerating invalidates the current codes, so it asks first.
  await page.goto(`${ORIGIN}/account/security`);
  await page.locator('#recovery-codes summary').click();
  await expect(page.getByText('Generate new codes? Your current recovery codes will stop working.')).toBeVisible();
  await page.locator('#recovery-codes').getByRole('button', { name: 'Generate new codes' }).click();
  await expect(page.getByText('Your new recovery codes')).toBeVisible();
  const recoveryCodes = (await page.locator('#new-recovery-codes li').allTextContents()).map((c) => c.trim());
  expect(recoveryCodes).not.toEqual(firstCodes);

  // The product asks for AAL2: the existing session is stepped up in place.
  await page.goto(MOCK);
  await page.getByRole('link', { name: 'Step up (two-step verification)' }).click();
  await page.waitForURL(/\/mfa\?interaction=/);
  await expectAccessible(page);
  await page.getByLabel('Code from your authenticator app').fill(nextTotp(secret));
  await submitAndLeave(page, page.getByRole('button', { name: 'Verify', exact: true }), MOCK);
  await expect(page.locator('#acr')).toHaveText('urn:aethirax:acr:aal2');
  await expect(page.locator('#amr')).toContainText('mfa');

  // A new browser: password, then the second factor (a recovery code).
  const context = await browser.newContext({ javaScriptEnabled: testInfo.project.use.javaScriptEnabled ?? true });
  const fresh = await context.newPage();
  await fresh.goto('/login');
  await fillPasswordLogin(fresh, email);
  await fresh.waitForURL(/\/mfa\?interaction=/);
  if (testInfo.project.use.javaScriptEnabled !== false) await fresh.getByText('Use a recovery code').click();
  else await fresh.locator('summary', { hasText: 'Use a recovery code' }).click();
  await fresh.getByLabel('Recovery code').fill(recoveryCodes[0]!);
  await fresh.getByRole('button', { name: 'Use recovery code' }).click();
  await fresh.waitForURL(/\/account$/);
  await context.close();
});
