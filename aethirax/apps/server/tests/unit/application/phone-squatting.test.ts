/**
 * Priority 10: phone number is never written to users until verification
 * confirms it. Starting (but never completing) verification for a number
 * must not block a different user from registering/verifying it.
 */
import { describe, test, expect } from 'bun:test';
import { SendPhoneVerificationUseCase } from '../../../src/application/use-cases/phone-verification.use-cases.js';
import {
  createMockUserRepo,
  createMockVerificationRepo,
  createMockSmsSender,
  createMockAuditRepo,
  createMockRateLimiter,
  createMockOtpHasher,
  makeTestUser,
} from '../../helpers/mocks.js';
import type { User } from '../../../src/domain/entities/index.js';

function buildUseCase(users: User[], verificationRepoOverrides: Parameters<typeof createMockVerificationRepo>[0] = {}) {
  const store = new Map(users.map((u) => [u.id, u] as const));
  const userRepo = createMockUserRepo({
    findById: async (id) => store.get(id) ?? null,
    existsByPhone: async (phone) => [...store.values()].some((u) => u.phoneNumber === phone),
    update: async (id, data) => {
      const existing = store.get(id);
      if (!existing) throw new Error('not found');
      const updated = { ...existing, ...data } as User;
      store.set(id, updated);
      return updated;
    },
  });

  const useCase = new SendPhoneVerificationUseCase(
    userRepo,
    createMockVerificationRepo(verificationRepoOverrides),
    createMockSmsSender(),
    createMockAuditRepo(),
    createMockRateLimiter(),
    createMockOtpHasher(),
    { verifyPhoneRateMax: 10, verifyPhoneRateWindowMs: 3600000 },
  );

  return { useCase, store };
}

describe('SendPhoneVerificationUseCase (Priority 10: no eager write, no squatting)', () => {
  test('starting verification for a number does not write it to users.phone_number', async () => {
    const user = makeTestUser({ id: 'user-1' });
    const { useCase, store } = buildUseCase([user]);

    await useCase.execute({ userId: 'user-1', phoneNumber: '+254700000000', ipAddress: '127.0.0.1', userAgent: 'ua' });

    expect(store.get('user-1')!.phoneNumber).toBeNull();
  });

  test('a second user can still start verification for the same unconfirmed number', async () => {
    const userA = makeTestUser({ id: 'user-a' });
    const userB = makeTestUser({ id: 'user-b' });
    const { useCase } = buildUseCase([userA, userB]);

    await useCase.execute({ userId: 'user-a', phoneNumber: '+254700000000', ipAddress: '127.0.0.1', userAgent: 'ua' });

    // user-b is not blocked just because user-a started (but never
    // completed) verification for the same number.
    await expect(
      useCase.execute({ userId: 'user-b', phoneNumber: '+254700000000', ipAddress: '127.0.0.1', userAgent: 'ua' }),
    ).resolves.toBeUndefined();
  });

  test('a number already confirmed by another user IS rejected', async () => {
    const ownerUser = { ...makeTestUser({ id: 'owner' }), phoneNumber: '+254700000000' } as User;
    const requester = makeTestUser({ id: 'requester' });
    const { useCase } = buildUseCase([ownerUser, requester]);

    await expect(
      useCase.execute({ userId: 'requester', phoneNumber: '+254700000000', ipAddress: '127.0.0.1', userAgent: 'ua' }),
    ).rejects.toThrow(/already associated/i);
  });
});
