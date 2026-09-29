/**
 * Priority 7: OTP tightening at the use-case level.
 * - New OTP supersedes the prior active one for the same user+type.
 * - Failed-attempt counter persists across regeneration (cap not
 *   bypassable by requesting a new code).
 * - Verification dispatches to HMAC for new rows, Argon2 only for legacy
 *   rows still within their validity window.
 *
 * A hand-built fake IVerificationRepository is used here (rather than the
 * generic mocks.ts one) because it needs to actually model supersede
 * semantics and the per-row algorithm tag to exercise the dispatch logic.
 */
import { describe, test, expect } from 'bun:test';
import { ConfirmEmailVerificationUseCase } from '../../../src/application/use-cases/email-verification.use-cases.js';
import { HmacOtpHasher } from '../../../src/adapters/outbound/security/hmac-otp.hasher.js';
import { createMockAuditRepo, createMockCacheStore, createMockSessionStore } from '../../helpers/mocks.js';
import type { IVerificationRepository } from '../../../src/ports/outbound/index.js';

interface FakeRow {
  otpHash: string;
  algorithm: 'hmac_sha256' | 'argon2id';
  usedAt: Date | null;
  expiresAt: Date;
  supersededAt: Date | null;
}

function createFakeVerificationRepo() {
  const rows = new Map<string, FakeRow>();
  let seq = 0;

  const repo: IVerificationRepository = {
    createEmailVerification: async (input) => {
      // Supersede any prior active row for this user+type.
      for (const row of rows.values()) {
        if (!row.usedAt && !row.supersededAt) row.supersededAt = new Date();
      }
      const id = `row-${seq++}`;
      rows.set(id, {
        otpHash: input.otpHash,
        algorithm: input.otpHashAlgorithm ?? 'hmac_sha256',
        usedAt: null,
        expiresAt: input.expiresAt,
        supersededAt: null,
      });
      return { id } as never;
    },
    findLatestEmailVerification: async () => null,
    findEmailVerificationById: async () => null,
    markEmailVerificationUsed: async () => {},
    verifyEmailOtpTransaction: async ({ verifyFn, onSuccess }) => {
      const active = [...rows.values()].find((r) => !r.supersededAt);
      if (!active) return { success: false, reason: 'not_found' };
      if (active.usedAt) return { success: false, reason: 'used' };
      if (new Date() > active.expiresAt) return { success: false, reason: 'expired' };

      const valid = await verifyFn(active.otpHash, active.algorithm, 'v1');
      if (!valid) return { success: false, reason: 'invalid' };

      active.usedAt = new Date();
      await onSuccess(null);
      return { success: true };
    },
    createPhoneVerification: async () => ({}) as never,
    findLatestPhoneVerification: async () => null,
    markPhoneVerificationUsed: async () => {},
    verifyPhoneOtpTransaction: async () => ({ success: false }),
    deleteExpiredAndUsedBefore: async () => 0,
  };

  return { repo, rows };
}

describe('OTP supersede-on-regen (Priority 7)', () => {
  test('creating a second OTP supersedes the first', async () => {
    const { repo, rows } = createFakeVerificationRepo();
    await repo.createEmailVerification({
      id: 'a', userId: 'u1', type: 'email_verification', otpHash: 'hash-a',
      expiresAt: new Date(Date.now() + 60_000), ipAddress: '127.0.0.1',
    });
    await repo.createEmailVerification({
      id: 'b', userId: 'u1', type: 'email_verification', otpHash: 'hash-b',
      expiresAt: new Date(Date.now() + 60_000), ipAddress: '127.0.0.1',
    });

    const values = [...rows.values()];
    expect(values[0]!.supersededAt).not.toBeNull();
    expect(values[1]!.supersededAt).toBeNull();
  });
});

describe('OTP attempt cap survives regeneration (Priority 7)', () => {
  test('requesting a new OTP does not reset the Redis attempt counter', async () => {
    const { repo } = createFakeVerificationRepo();
    const otpHasher = new HmacOtpHasher('test-secret-at-least-32-characters-long');
    const cacheStore = createMockCacheStore();
    const auditRepo = createMockAuditRepo();
    const useCase = new ConfirmEmailVerificationUseCase(repo, auditRepo, otpHasher, cacheStore, otpHasher, createMockSessionStore());

    await repo.createEmailVerification({
      id: 'a', userId: 'u1', type: 'email_verification', otpHash: await otpHasher.hash('111111'),
      expiresAt: new Date(Date.now() + 60_000), ipAddress: '127.0.0.1',
    });

    // Exhaust attempts with wrong codes.
    for (let i = 0; i < 5; i++) {
      await expect(useCase.execute({ userId: 'u1', otp: '000000', ipAddress: '127.0.0.1', userAgent: 'ua' })).rejects.toThrow();
    }

    // Regenerate — a fresh OTP, but the attempt counter (keyed by user+type,
    // not by OTP id) must NOT have been reset.
    await repo.createEmailVerification({
      id: 'b', userId: 'u1', type: 'email_verification', otpHash: await otpHasher.hash('222222'),
      expiresAt: new Date(Date.now() + 60_000), ipAddress: '127.0.0.1',
    });

    // Even the correct new code is rejected because the cap was already hit
    // (the repo layer treats an attempt-exceeded verifyFn result the same
    // as a wrong code — both surface as OTP_INVALID — but the rejection
    // itself proves the cap wasn't bypassed by regenerating).
    await expect(useCase.execute({ userId: 'u1', otp: '222222', ipAddress: '127.0.0.1', userAgent: 'ua' })).rejects.toThrow();
  });
});

describe('OTP dual-verify dispatch (Priority 7)', () => {
  test('verifies new HMAC rows via the HMAC hasher', async () => {
    const { repo } = createFakeVerificationRepo();
    const otpHasher = new HmacOtpHasher('test-secret-at-least-32-characters-long');
    const cacheStore = createMockCacheStore();
    const auditRepo = createMockAuditRepo();
    const useCase = new ConfirmEmailVerificationUseCase(repo, auditRepo, otpHasher, cacheStore, otpHasher, createMockSessionStore());

    await repo.createEmailVerification({
      id: 'a', userId: 'u1', type: 'email_verification', otpHash: await otpHasher.hash('654321'),
      otpHashAlgorithm: 'hmac_sha256',
      expiresAt: new Date(Date.now() + 60_000), ipAddress: '127.0.0.1',
    });

    await expect(
      useCase.execute({ userId: 'u1', otp: '654321', ipAddress: '127.0.0.1', userAgent: 'ua' }),
    ).resolves.toBeUndefined();
  });

  test('verifies legacy argon2id rows via the legacy hasher, not the HMAC one', async () => {
    const { repo } = createFakeVerificationRepo();
    const otpHasher = new HmacOtpHasher('test-secret-at-least-32-characters-long');
    const cacheStore = createMockCacheStore();
    const auditRepo = createMockAuditRepo();

    // A fake legacy hasher that uses a totally different scheme.
    const legacyOtpHasher = {
      hash: async (otp: string) => `legacy:${otp}`,
      verify: async (hash: string, otp: string) => hash === `legacy:${otp}`,
    };
    const useCase = new ConfirmEmailVerificationUseCase(repo, auditRepo, otpHasher, cacheStore, legacyOtpHasher, createMockSessionStore());

    await repo.createEmailVerification({
      id: 'a', userId: 'u1', type: 'email_verification', otpHash: 'legacy:111222',
      otpHashAlgorithm: 'argon2id',
      expiresAt: new Date(Date.now() + 60_000), ipAddress: '127.0.0.1',
    });

    await expect(
      useCase.execute({ userId: 'u1', otp: '111222', ipAddress: '127.0.0.1', userAgent: 'ua' }),
    ).resolves.toBeUndefined();
  });
});
