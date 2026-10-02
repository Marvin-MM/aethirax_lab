/**
 * A 6-digit code is single-use under concurrency (row lock, Read Committed):
 * parallel confirmations with the same correct code succeed exactly once.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, STRONG_PASSWORD, uniqueEmail, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

describe('OTP single use', () => {
  test('parallel confirmations of one e-mail code: exactly one wins', async () => {
    const jar = await h.newBrowser();
    const email = uniqueEmail('otp-race');
    await h.http('POST', '/api/v1/auth/signup', { jar, body: { email, password: STRONG_PASSWORD, first_name: 'O', last_name: 'R' } });
    const code = await h.latestEmailOtp(email, 'verification_otp');

    const results = await Promise.all(Array.from({ length: 6 }, () => h.http('POST', '/api/v1/auth/verify-email/confirm', { jar, body: { otp: code } })));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    expect(results.every((r) => r.status === 200 || (r.status >= 400 && r.status < 500))).toBe(true);
    const row = await getPrismaClient().emailVerification.findFirst({ where: { user: { email } }, orderBy: { created_at: 'desc' } });
    expect(row?.used_at).not.toBeNull();
  });
});
