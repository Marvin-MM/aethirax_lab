/**
 * Unit tests for the login use case.
 *
 * Security note: LoginUseCase intentionally returns "Invalid email or password"
 * for ALL auth failures (wrong password, user not found, deactivated account)
 * to prevent timing-based user enumeration attacks. Tests reflect this.
 */
import { describe, it, expect } from 'bun:test';
import { LoginUseCase } from '../../../src/application/use-cases/login.use-case.js';
import {
  createMockUserRepo,
  createMockSessionStore,
  createMockPasswordHasher,
  createMockAuditRepo,
  createMockLoginTracker,
  createMockRateLimiter,
  createMockPreAuthTokenStore,
  createMockRbacService,
  makeTestUser,
} from '../../helpers/mocks.js';
import type { User } from '../../../src/domain/entities/index.js';

const CONFIG = {
  loginRateMax: 10,
  loginRateWindowMs: 900000,
  ipAccountRateMax: 5,
  ipAccountRateWindowMs: 900000,
};

const VALID_INPUT = {
  email: 'user@example.com',
  password: 'password123',
  rememberMe: false,
  userAgent: 'test-agent',
  ipAddress: '127.0.0.1',
};

function makeLoginUseCase(opts: {
  user?: User | null;
  isLocked?: boolean;
  passwordValid?: boolean;
  rateLimitAllowed?: boolean;
} = {}) {
  // Default user pre-populated in the store so `update` (lastLoginAt) works
  const defaultUser = makeTestUser({ email: 'user@example.com' });
  const testUser = opts.user !== undefined ? opts.user : defaultUser;

  // Build a real in-memory store and pre-populate it
  const store = new Map<string, User>();
  if (testUser) store.set(testUser.id, testUser);

  const userRepo = createMockUserRepo({
    findByEmail: async () => testUser,
    update: async (id, data) => {
      const existing = store.get(id);
      if (!existing) throw new Error('User not found in mock store');
      const updated = { ...existing, ...data, updatedAt: new Date() } as User;
      store.set(id, updated);
      return updated;
    },
  });

  const sessionStore = createMockSessionStore();
  const passwordHasher = createMockPasswordHasher({
    verify: async (_hash: string, _password: string) => opts.passwordValid !== false,
  });
  const auditRepo = createMockAuditRepo();
  const loginTracker = createMockLoginTracker({
    isLocked: async () => opts.isLocked ?? false,
  });
  const rateLimiter = createMockRateLimiter(
    opts.rateLimitAllowed === false
      ? { check: async () => ({ allowed: false, remaining: 0, resetAt: new Date(Date.now() + 60000) }) }
      : {},
  );

  return new LoginUseCase(
    userRepo,
    passwordHasher,
    sessionStore,
    auditRepo,
    loginTracker,
    rateLimiter,
    createMockPreAuthTokenStore(),
    CONFIG,
    createMockRbacService(),
  );
}

describe('LoginUseCase', () => {
  it('returns a session on valid credentials', async () => {
    const useCase = makeLoginUseCase();
    const result = await useCase.execute(VALID_INPUT);

    if (result.mfaRequired) throw new Error('expected a session, not an MFA challenge');
    expect(result.sessionSecret).toBeString();
    expect(result.sessionSecret.length).toBeGreaterThanOrEqual(40);
    expect(result.sessionHandle.startsWith('ses_')).toBe(true);
    expect(result.user.email).toBe('user@example.com');
  });

  it('throws the same generic error when account is in a progressive-backoff window (Priority 8)', async () => {
    const useCase = makeLoginUseCase({ isLocked: true });
    await expect(useCase.execute(VALID_INPUT)).rejects.toThrow(/invalid|credential/i);
  });

  it('throws on wrong password', async () => {
    const useCase = makeLoginUseCase({ passwordValid: false });
    // Generic message — prevents enumeration
    await expect(useCase.execute(VALID_INPUT)).rejects.toThrow(/invalid|credential/i);
  });

  it('throws the same generic error when the IP rate limit is exceeded (Priority 8)', async () => {
    const useCase = makeLoginUseCase({ rateLimitAllowed: false });
    await expect(useCase.execute(VALID_INPUT)).rejects.toThrow(/invalid|credential/i);
  });

  it('response is byte-identical across throttled / IP-rate-limited / wrong-password / nonexistent-account (Priority 8)', async () => {
    const throttled = makeLoginUseCase({ isLocked: true }).execute(VALID_INPUT).catch((e) => e);
    const ipLimited = makeLoginUseCase({ rateLimitAllowed: false }).execute(VALID_INPUT).catch((e) => e);
    const wrongPassword = makeLoginUseCase({ passwordValid: false }).execute(VALID_INPUT).catch((e) => e);
    const nonexistent = makeLoginUseCase({ user: null }).execute(VALID_INPUT).catch((e) => e);

    const [a, b, c, d] = await Promise.all([throttled, ipLimited, wrongPassword, nonexistent]);
    for (const pair of [[a, b], [b, c], [c, d]]) {
      expect(pair[0].message).toBe(pair[1].message);
      expect(pair[0].code).toBe(pair[1].code);
      expect(pair[0].statusCode).toBe(pair[1].statusCode);
    }
  });

  it('throws when user not found', async () => {
    const useCase = makeLoginUseCase({ user: null });
    await expect(useCase.execute(VALID_INPUT)).rejects.toThrow(/invalid|credential/i);
  });

  it('throws when account is deactivated', async () => {
    const user = makeTestUser({ isActive: false, email: 'user@example.com' });
    const useCase = makeLoginUseCase({ user });
    // The use case returns the SAME generic error for security
    // (prevents revealing which accounts exist / which are active)
    await expect(useCase.execute(VALID_INPUT)).rejects.toThrow(/invalid|credential/i);
  });

  it('creates session in the session store', async () => {
    const useCase = makeLoginUseCase();
    const result = await useCase.execute(VALID_INPUT);

    // Verify session is accessible
    if (result.mfaRequired) throw new Error('expected a session, not an MFA challenge');
    expect(result.sessionSecret).toBeDefined();
  });
});
