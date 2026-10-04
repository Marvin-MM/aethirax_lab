/**
 * Account lifecycle (§18): Path B recovery (with time travel through the
 * waiting period), "this wasn't me", and deletion with restore.
 */
import { e2eSql, expect, expectAccessible, fillPasswordLogin, NEW_PASSWORD, ORIGIN, PASSWORD, signUpThroughMock, sixDigitCode, test, twelveDigitCode, uniqueEmail, waitForMail } from './support';

test('Path B: recovery e-mail, both codes, waiting period, then a new password', async ({ page }) => {
  const email = uniqueEmail('pathb');
  const recovery = uniqueEmail('pathb-recovery');
  await signUpThroughMock(page, email);

  // A recovery address (the fresh session is a recent step-up).
  await page.goto(`${ORIGIN}/account/security`);
  let since = Date.now();
  await page.getByLabel('Recovery e-mail address').fill(recovery);
  await page.getByRole('button', { name: 'Send code' }).click();
  await page.getByLabel('6-digit code').fill(sixDigitCode((await waitForMail(recovery, { since })).text));
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByText('Recovery e-mail address verified.')).toBeVisible();
  await page.context().clearCookies();

  /** Starts recovery and proves the primary address; returns when the next code was requested. */
  const startRecovery = async (): Promise<number> => {
    await page.goto('/recover');
    await page.waitForURL(/\/recover\?interaction=/);
    await expectAccessible(page);
    await page.getByLabel('E-mail address').fill(email);
    since = Date.now();
    await page.getByRole('button', { name: 'Start recovery' }).click();
    await page.getByLabel('6-digit code').fill(sixDigitCode((await waitForMail(email, { since, subject: /code|Verify/i })).text));
    const verifiedAt = Date.now();
    await page.getByRole('button', { name: 'Verify' }).click();
    return verifiedAt;
  };

  const secondCodeSince = await startRecovery();
  await page.getByLabel('6-digit code').fill(sixDigitCode((await waitForMail(recovery, { since: secondCodeSince, subject: /code|Verify/i })).text));
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByText(/Your request is in its waiting period/)).toBeVisible();

  // Time travel: the waiting period is over.
  await e2eSql("UPDATE account_recovery_requests SET available_at = now() - interval '1 minute' WHERE user_id = (SELECT id FROM users WHERE email = $1)", [email]);

  await startRecovery();
  await page.getByLabel('New password').fill(NEW_PASSWORD);
  await page.getByRole('button', { name: 'Finish recovery' }).click();
  await page.waitForURL(/\/account\/security/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Security');
});

test("this wasn't me: lockdown, then a forced reset at the next sign-in", async ({ page }) => {
  const email = uniqueEmail('report');
  await signUpThroughMock(page, email);

  // A security notification (password changed) carries a report code.
  await page.goto(`${ORIGIN}/account/security`);
  const since = Date.now();
  await page.getByLabel('Current password').fill(PASSWORD);
  await page.getByLabel('New password').fill(NEW_PASSWORD);
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByText('Your password was changed.')).toBeVisible();
  const notice = await waitForMail(email, { since, subject: /password was changed/i });

  await page.context().clearCookies();
  await page.goto('/security/report');
  await expectAccessible(page);
  await page.getByLabel('E-mail address').fill(email);
  await page.getByLabel('12-digit security code').fill(twelveDigitCode(notice.text));
  await page.getByRole('button', { name: 'Secure my account' }).click();
  await expect(page.getByRole('heading', { name: 'Your account is secured' })).toBeVisible();

  // Next sign-in: prove the address, set a new password, review factors.
  await page.goto('/login');
  const resetSince = Date.now();
  await fillPasswordLogin(page, email, NEW_PASSWORD);
  await page.waitForURL(/\/verify-email\?interaction=/);
  await page.getByLabel('6-digit code').fill(sixDigitCode((await waitForMail(email, { since: resetSince, subject: /code|Verify/i })).text));
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForURL(/\/new-password\?interaction=/);
  await expectAccessible(page);
  await page.getByLabel('New password').fill('yet another long passphrase for e2e');
  await page.getByRole('button', { name: 'Save password' }).click();
  await page.waitForURL(/\/review-security\?interaction=/);
  await expectAccessible(page);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.waitForURL(/\/account$/);
});

test('delete the account, then restore it by signing in', async ({ page }) => {
  const email = uniqueEmail('delete');
  await signUpThroughMock(page, email);
  await page.goto(`${ORIGIN}/account/delete`);
  await expectAccessible(page);
  // Typed confirmation: another address is refused.
  await page.getByLabel('Your e-mail address').fill('someone-else@e2e.example.test');
  await page.getByRole('button', { name: 'Delete my account' }).click();
  await expect(page.getByText('This does not match your account’s e-mail address.').first()).toBeVisible();
  await page.getByLabel('Your e-mail address').fill(email.toUpperCase());
  await page.getByRole('button', { name: 'Delete my account' }).click();
  await page.waitForURL(/\/logged-out\?notice=deletion_scheduled/);

  await page.goto('/login');
  await fillPasswordLogin(page, email);
  await page.waitForURL(/\/restore-account\?interaction=/);
  await expectAccessible(page);
  await page.getByRole('button', { name: 'Restore my account' }).click();
  await page.waitForURL(/\/account$/);
});
