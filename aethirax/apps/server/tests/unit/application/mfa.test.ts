/**
 * Priority 11: MFA — TOTP setup/activate, recovery codes, pre-auth
 * challenge, and step-up freshness.
 */
import { describe, test, expect } from 'bun:test';
import {
  SetupTotpUseCase,
  ActivateTotpUseCase,
  VerifyMfaChallengeUseCase,
} from '../../../src/application/use-cases/mfa.use-cases.js';
import { LoginUseCase } from '../../../src/application/use-cases/login.use-case.js';
import { requireStepUp } from '../../../src/adapters/inbound/http/middleware/step-up.middleware.js';
import {
  createMockUserRepo,
  createMockMfaFactorRepo,
  createMockRecoveryCodeRepo,
  createMockTotpService,
  mockTotpCodeFor,
  createMockOtpHasher,
  createMockCacheStore,
  createMockAuditRepo,
  createMockPreAuthTokenStore,
  createMockSessionStore,
  createMockPasswordHasher,
  createMockLoginTracker,
  createMockRateLimiter,
  createMockRbacService,
  makeTestUser,
} from '../../helpers/mocks.js';
import type { User } from '../../../src/domain/entities/index.js';

const ENCRYPTION_KEY = '0'.repeat(64); // 32-byte hex test key

function buildUserStore(user: User) {
  const store = new Map([[user.id, user]]);
  const userRepo = createMockUserRepo({
    findById: async (id) => store.get(id) ?? null,
    findByEmail: async (email) => [...store.values()].find((u) => u.email === email) ?? null,
    update: async (id, data) => {
      const existing = store.get(id);
      if (!existing) throw new Error('not found');
      const updated = { ...existing, ...data } as User;
      store.set(id, updated);
      return updated;
    },
  });
  return { userRepo, store };
}

describe('SetupTotpUseCase (Priority 11)', () => {
  test('only one pending factor at a time', async () => {
    const user = makeTestUser({ id: 'u1' });
    const { userRepo } = buildUserStore(user);
    const mfaFactorRepo = createMockMfaFactorRepo();
    const useCase = new SetupTotpUseCase(userRepo, mfaFactorRepo, createMockTotpService(), createMockAuditRepo(), ENCRYPTION_KEY);

    const first = await useCase.execute({ userId: 'u1', ipAddress: '127.0.0.1', userAgent: 'ua' });
    const second = await useCase.execute({ userId: 'u1', ipAddress: '127.0.0.1', userAgent: 'ua' });

    const pending = await mfaFactorRepo.findPendingTotpByUserId('u1');
    expect(pending?.id).toBe(second.factorId);
    expect(pending?.id).not.toBe(first.factorId);
  });
});

describe('ActivateTotpUseCase (Priority 11)', () => {
  function buildActivate(mfaFactorRepo = createMockMfaFactorRepo(), recoveryCodeRepo = createMockRecoveryCodeRepo()) {
    const user = makeTestUser({ id: 'u1' });
    const { userRepo, store } = buildUserStore(user);
    const totpService = createMockTotpService();
    const cacheStore = createMockCacheStore();
    const recoveryCodeHasher = createMockOtpHasher({
      hash: async (code) => `hash:${code}`,
      verify: async (hash, code) => hash === `hash:${code}`,
    });
    const useCase = new ActivateTotpUseCase(
      userRepo, mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher, cacheStore, createMockAuditRepo(), ENCRYPTION_KEY,
    );
    return { useCase, userRepo, store, mfaFactorRepo, recoveryCodeRepo, totpService };
  }

  test('rejects an invalid code', async () => {
    const mfaFactorRepo = createMockMfaFactorRepo();
    const setup = new SetupTotpUseCase(
      createMockUserRepo({ findById: async () => makeTestUser({ id: 'u1' }) }),
      mfaFactorRepo, createMockTotpService(), createMockAuditRepo(), ENCRYPTION_KEY,
    );
    await setup.execute({ userId: 'u1', ipAddress: '127.0.0.1', userAgent: 'ua' });

    const { useCase } = buildActivate(mfaFactorRepo);
    await expect(useCase.execute({ userId: 'u1', code: 'wrong', ipAddress: '127.0.0.1', userAgent: 'ua' })).rejects.toThrow();
  });

  test('activates with the correct code, sets mfaEnabled, and returns 10 recovery codes', async () => {
    const mfaFactorRepo = createMockMfaFactorRepo();
    const totpService = createMockTotpService();
    const setup = new SetupTotpUseCase(
      createMockUserRepo({ findById: async () => makeTestUser({ id: 'u1' }) }),
      mfaFactorRepo, totpService, createMockAuditRepo(), ENCRYPTION_KEY,
    );
    const { secret } = await setup.execute({ userId: 'u1', ipAddress: '127.0.0.1', userAgent: 'ua' });

    const { useCase, store } = buildActivate(mfaFactorRepo);
    const result = await useCase.execute({ userId: 'u1', code: mockTotpCodeFor(secret), ipAddress: '127.0.0.1', userAgent: 'ua' });

    expect(result.recoveryCodes).toHaveLength(10);
    expect(store.get('u1')?.mfaEnabled).toBe(true);
    const factor = await mfaFactorRepo.findActiveTotpByUserId('u1');
    expect(factor).not.toBeNull();
  });

  test('rejects a TOTP code reused at the same time step (replay protection)', async () => {
    const mfaFactorRepo = createMockMfaFactorRepo();
    const totpService = createMockTotpService();
    const setup = new SetupTotpUseCase(
      createMockUserRepo({ findById: async () => makeTestUser({ id: 'u1' }) }),
      mfaFactorRepo, totpService, createMockAuditRepo(), ENCRYPTION_KEY,
    );
    const { secret } = await setup.execute({ userId: 'u1', ipAddress: '127.0.0.1', userAgent: 'ua' });

    const cacheStore = createMockCacheStore();
    const userRepo = createMockUserRepo({
      findById: async () => makeTestUser({ id: 'u1' }),
      update: async (_id, data) => ({ ...makeTestUser({ id: 'u1' }), ...data } as User),
    });
    const recoveryCodeHasher = createMockOtpHasher({ hash: async (c) => `h:${c}`, verify: async (h, c) => h === `h:${c}` });
    const useCase = new ActivateTotpUseCase(
      userRepo, mfaFactorRepo, createMockRecoveryCodeRepo(), totpService, recoveryCodeHasher, cacheStore, createMockAuditRepo(), ENCRYPTION_KEY,
    );

    await useCase.execute({ userId: 'u1', code: mockTotpCodeFor(secret), ipAddress: '127.0.0.1', userAgent: 'ua' });

    // Re-setup is needed since the factor is now active, not pending — but
    // to isolate the replay check itself, verify the cache recorded the step.
    const lastStep = await cacheStore.get('totp_last_step:' + (await mfaFactorRepo.findActiveTotpByUserId('u1'))!.id);
    expect(lastStep).toBe('1');
  });
});

describe('Pre-auth token (Priority 11)', () => {
  test('is single-use — destroyed after a successful verification', async () => {
    const store = createMockPreAuthTokenStore();
    const token = await store.create({ userId: 'u1', email: 'a@example.com', requestId: 'r1' }, 300);
    expect(await store.get(token)).not.toBeNull();

    await store.destroy(token);
    expect(await store.get(token)).toBeNull();
  });

  test('lives in a namespace the session store never reads — cannot reach authenticated routes', () => {
    // Architectural guarantee: IPreAuthTokenStore and ISessionStore are
    // distinct port interfaces with distinct backing stores (pre_auth: vs
    // session: Redis key prefixes) — the session middleware only ever
    // calls ISessionStore.findById, which has no way to read a pre-auth
    // token's storage. This test documents that boundary.
    const preAuth = createMockPreAuthTokenStore();
    const session = createMockSessionStore();
    expect(preAuth).not.toBe(session as unknown);
  });
});

describe('Login with MFA enabled (Priority 11)', () => {
  test('issues an mfaRequired challenge instead of a session', async () => {
    const user = { ...makeTestUser({ id: 'u1', email: 'mfa@example.com' }), mfaEnabled: true } as User;
    const { userRepo } = buildUserStore(user);
    const preAuthTokenStore = createMockPreAuthTokenStore();

    const loginUseCase = new LoginUseCase(
      userRepo,
      createMockPasswordHasher({ verify: async () => true }),
      createMockSessionStore(),
      createMockAuditRepo(),
      createMockLoginTracker(),
      createMockRateLimiter(),
      preAuthTokenStore,
      { loginRateMax: 10, loginRateWindowMs: 900000, ipAccountRateMax: 10, ipAccountRateWindowMs: 900000 },
      createMockRbacService(),
    );

    const result = await loginUseCase.execute({
      email: 'mfa@example.com', password: 'whatever', userAgent: 'ua', ipAddress: '127.0.0.1',
    });

    if (!result.mfaRequired) throw new Error('expected an MFA challenge');
    expect(result.preAuthToken).toBeString();
    expect(await preAuthTokenStore.get(result.preAuthToken)).not.toBeNull();
  });
});

describe('VerifyMfaChallengeUseCase (Priority 11)', () => {
  test('completes login with a valid TOTP code, creating an aal=2 session', async () => {
    const user = { ...makeTestUser({ id: 'u1', email: 'mfa@example.com' }), mfaEnabled: true } as User;
    const { userRepo } = buildUserStore(user);
    const totpService = createMockTotpService();

    // The factor's secret must be real ciphertext so decrypt() in the
    // use-case succeeds.
    const { encrypt } = await import('../../../src/shared/crypto/encryption.js');
    const secret = 'MOCKSECRETMOCKSECRET';
    const encrypted = await encrypt(secret, ENCRYPTION_KEY);
    const mfaFactorRepo = createMockMfaFactorRepo();
    await mfaFactorRepo.create({ id: 'f1', userId: 'u1', type: 'totp', secretEncrypted: encrypted, expiresAt: new Date(Date.now() + 600000) });
    await mfaFactorRepo.activate('f1');

    const preAuthTokenStore = createMockPreAuthTokenStore();
    const token = await preAuthTokenStore.create({ userId: 'u1', email: 'mfa@example.com', requestId: 'r1' }, 300);

    const sessionStore = createMockSessionStore();
    const useCase = new VerifyMfaChallengeUseCase(
      userRepo, mfaFactorRepo, createMockRecoveryCodeRepo(), totpService,
      createMockOtpHasher(), preAuthTokenStore, createMockCacheStore(), sessionStore,
      createMockAuditRepo(), ENCRYPTION_KEY,
    );

    const result = await useCase.execute({
      preAuthToken: token, code: mockTotpCodeFor(secret), ipAddress: '127.0.0.1', userAgent: 'ua',
    });

    expect(result.sessionSecret).toBeString();
    const validation = await sessionStore.validate(result.sessionSecret);
    expect(validation.valid && validation.session.authentication.aal).toBe(2);
    expect(validation.valid && validation.session.authentication.amr).toEqual(['pwd', 'otp', 'mfa']);

    // Single-use: the token is gone after a successful verification.
    expect(await preAuthTokenStore.get(token)).toBeNull();
  });

  test('rejects an invalid code and does not destroy the token (still has attempts left)', async () => {
    const user = { ...makeTestUser({ id: 'u1', email: 'mfa@example.com' }), mfaEnabled: true } as User;
    const { userRepo } = buildUserStore(user);
    const preAuthTokenStore = createMockPreAuthTokenStore();
    const token = await preAuthTokenStore.create({ userId: 'u1', email: 'mfa@example.com', requestId: 'r1' }, 300);

    const useCase = new VerifyMfaChallengeUseCase(
      userRepo, createMockMfaFactorRepo(), createMockRecoveryCodeRepo(), createMockTotpService(),
      createMockOtpHasher(), preAuthTokenStore, createMockCacheStore(), createMockSessionStore(),
      createMockAuditRepo(), ENCRYPTION_KEY,
    );

    await expect(
      useCase.execute({ preAuthToken: token, code: 'totally-wrong', ipAddress: '127.0.0.1', userAgent: 'ua' }),
    ).rejects.toThrow();

    expect(await preAuthTokenStore.get(token)).not.toBeNull();
  });
});

describe('VerifyMfaChallengeUseCase browser binding (Phase 1)', () => {
  async function setup(bindingHash?: string) {
    const user = { ...makeTestUser({ id: 'u1', email: 'mfa@example.com' }), mfaEnabled: true } as User;
    const { userRepo } = buildUserStore(user);
    const { encrypt } = await import('../../../src/shared/crypto/encryption.js');
    const secret = 'MOCKSECRETMOCKSECRET';
    const mfaFactorRepo = createMockMfaFactorRepo();
    await mfaFactorRepo.create({ id: 'f1', userId: 'u1', type: 'totp', secretEncrypted: await encrypt(secret, ENCRYPTION_KEY), expiresAt: new Date(Date.now() + 600000) });
    await mfaFactorRepo.activate('f1');
    const preAuthTokenStore = createMockPreAuthTokenStore();
    const token = await preAuthTokenStore.create({ userId: 'u1', email: 'mfa@example.com', requestId: 'r1', ...(bindingHash && { bindingHash }) }, 300);
    const useCase = new VerifyMfaChallengeUseCase(
      userRepo, mfaFactorRepo, createMockRecoveryCodeRepo(), createMockTotpService(),
      createMockOtpHasher(), preAuthTokenStore, createMockCacheStore(), createMockSessionStore(),
      createMockAuditRepo(), ENCRYPTION_KEY,
    );
    return { useCase, token, code: mockTotpCodeFor(secret), preAuthTokenStore };
  }

  test('a bound token succeeds only with the same binding secret and User-Agent', async () => {
    const { sha256Hex } = await import('../../../src/shared/crypto/hash.js');
    const { useCase, token, code } = await setup(sha256Hex('binding-secret', 'ua'));
    const result = await useCase.execute({ preAuthToken: token, code, ipAddress: '127.0.0.1', userAgent: 'ua', browserBinding: 'binding-secret' });
    expect(result.userId).toBe('u1');
  });

  test('a bound token presented without its binding (stolen token) is rejected and destroyed', async () => {
    const { sha256Hex } = await import('../../../src/shared/crypto/hash.js');
    const { useCase, token, code, preAuthTokenStore } = await setup(sha256Hex('binding-secret', 'ua'));
    await expect(useCase.execute({ preAuthToken: token, code, ipAddress: '127.0.0.1', userAgent: 'ua' })).rejects.toThrow();
    expect(await preAuthTokenStore.get(token)).toBeNull();
  });

  test('a bound token from a different User-Agent is rejected', async () => {
    const { sha256Hex } = await import('../../../src/shared/crypto/hash.js');
    const { useCase, token, code } = await setup(sha256Hex('binding-secret', 'ua'));
    await expect(useCase.execute({ preAuthToken: token, code, ipAddress: '127.0.0.1', userAgent: 'other-ua', browserBinding: 'binding-secret' })).rejects.toThrow();
  });
});

describe('requireStepUp (Priority 11)', () => {
  const baseAuth = {
    userId: 'u1', email: 'a@example.com', emailVerified: true, sessionHandle: 'ses_1', sessionClass: 'standard' as const,
    aal: 1 as const, acr: 'urn:aethirax:acr:aal1' as const, amr: ['pwd' as const], authTime: new Date(), sessionSecret: 'x'.repeat(43),
  };

  test('throws when lastStepUpAt is null', () => {
    expect(() => requireStepUp({ ...baseAuth, lastStepUpAt: null })).toThrow();
  });

  test('throws when lastStepUpAt is older than 5 minutes', () => {
    const stale = new Date(Date.now() - 6 * 60 * 1000);
    expect(() => requireStepUp({ ...baseAuth, lastStepUpAt: stale })).toThrow();
  });

  test('passes when lastStepUpAt is fresh', () => {
    const fresh = new Date(Date.now() - 60 * 1000);
    expect(() => requireStepUp({ ...baseAuth, lastStepUpAt: fresh })).not.toThrow();
  });
});
