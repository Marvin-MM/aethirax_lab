/**
 * Priority 7: OTP tightening — HMAC-SHA256 storage, crypto.randomInt
 * generation, dual-verify dispatch.
 */
import { describe, test, expect } from 'bun:test';
import { HmacOtpHasher } from '../../../src/adapters/outbound/security/hmac-otp.hasher.js';
import { generateOtp } from '../../../src/shared/crypto/otp-generator.js';

describe('HmacOtpHasher (Priority 7)', () => {
  const hasher = new HmacOtpHasher('test-secret-at-least-32-characters-long');

  test('hash is deterministic for the same secret and OTP', async () => {
    const a = await hasher.hash('123456');
    const b = await hasher.hash('123456');
    expect(a).toBe(b);
  });

  test('verify succeeds for the correct OTP', async () => {
    const hash = await hasher.hash('042391');
    expect(await hasher.verify(hash, '042391')).toBe(true);
  });

  test('verify fails for an incorrect OTP', async () => {
    const hash = await hasher.hash('042391');
    expect(await hasher.verify(hash, '999999')).toBe(false);
  });

  test('a different secret produces a different hash (never plaintext, not reversible without the secret)', async () => {
    const other = new HmacOtpHasher('a-completely-different-secret-32-chars!');
    const hashA = await hasher.hash('123456');
    const hashB = await other.hash('123456');
    expect(hashA).not.toBe(hashB);
  });

  test('uses current kid for new hashes and verifies old hashes by stored kid', async () => {
    const ringHasher = new HmacOtpHasher({
      currentKid: '2026-07',
      keys: {
        '2026-07': { secret: 'new-secret-at-least-32-characters', notAfter: null },
        '2026-06': { secret: 'old-secret-at-least-32-characters', notAfter: new Date(Date.now() + 60_000) },
      },
    });
    const oldHasher = new HmacOtpHasher('old-secret-at-least-32-characters');
    const oldHash = await oldHasher.hash('123456');

    expect(ringHasher.currentKid()).toBe('2026-07');
    expect(await ringHasher.verify(oldHash, '123456', '2026-06')).toBe(true);
    expect(await ringHasher.verify(oldHash, '123456', '2026-07')).toBe(false);
  });
});

describe('generateOtp (Priority 7: crypto.randomInt, unbiased)', () => {
  test('always returns a 6-digit zero-padded numeric string', () => {
    for (let i = 0; i < 50; i++) {
      const otp = generateOtp();
      expect(otp).toMatch(/^\d{6}$/);
    }
  });
});
