/**
 * §5: a pending phone change applies only once verified, and replacing a
 * verified number notifies the account owner by e-mail (exactly once).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

function randomUgPhone(): string {
  return `+2567${String(Math.floor(Math.random() * 1e8)).padStart(8, '0')}`;
}

async function verifyPhone(jar: Awaited<ReturnType<Harness['newBrowser']>>, phone: string): Promise<void> {
  expect((await h.http('PATCH', '/api/v1/auth/profile/phone', { jar, body: { phone_number: phone } })).status).toBe(200);
  const sms = h.sms.filter((m) => m.phoneNumber.replace(/\s/g, '') === phone).at(-1);
  expect(sms).toBeDefined();
  expect((await h.http('POST', '/api/v1/auth/verify-phone/confirm', { jar, body: { otp: sms!.otp } })).status).toBe(200);
}

const phoneChangedNotices = (email: string): Promise<number> =>
  getPrismaClient().outboxEvent.count({
    where: { to_address: email, template: 'security_notification', payload: { path: ['type'], equals: 'phone_changed' } },
  });

describe('phone change notice', () => {
  test('a first verified number sends no notice; replacing it sends exactly one, with the new number masked', async () => {
    const { jar, email } = await h.createVerifiedUser('phone-notice');

    await verifyPhone(jar, randomUgPhone());
    expect(await phoneChangedNotices(email)).toBe(0);

    const second = randomUgPhone();
    await verifyPhone(jar, second);
    expect(await phoneChangedNotices(email)).toBe(1);

    const row = await getPrismaClient().outboxEvent.findFirst({
      where: { to_address: email, template: 'security_notification', payload: { path: ['type'], equals: 'phone_changed' } },
    });
    const details = (row!.payload as { details: { maskedAddress: string } }).details;
    expect(details.maskedAddress.endsWith(second.slice(-4))).toBe(true);
    expect(JSON.stringify(row!.payload)).not.toContain(second);
  });
});
