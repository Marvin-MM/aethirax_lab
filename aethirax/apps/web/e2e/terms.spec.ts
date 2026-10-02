/**
 * A material change to the terms (§6.5) interrupts the next sign-in. Runs
 * after every other project: publishing a version affects every account.
 */
import { createHash } from 'node:crypto';
import { e2eSql, expectAccessible, fillPasswordLogin, signUpThroughMock, test, uniqueEmail } from './support';

test('a new material terms version must be accepted at the next sign-in', async ({ page }) => {
  const email = uniqueEmail('terms');
  await signUpThroughMock(page, email);
  const version = `2026-10-${Date.now()}`;
  await e2eSql(
    'INSERT INTO legal_documents (id, type, version, is_material_change, content_url, content_sha256, published_at) VALUES (gen_random_uuid(), $1, $2, true, $3, $4, now() - interval \'1 second\')',
    ['terms_of_service', version.slice(0, 50), `https://legal.example.test/terms/${version}`, createHash('sha256').update(version).digest('hex')],
  );
  await page.context().clearCookies();
  await page.goto('/login');
  await fillPasswordLogin(page, email);
  await page.waitForURL(/\/terms\?interaction=/);
  await expectAccessible(page);
  for (const box of await page.getByRole('checkbox').all()) await box.check();
  await page.getByRole('button', { name: 'Accept and continue' }).click();
  await page.waitForURL(/\/account$/);
});
