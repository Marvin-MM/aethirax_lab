/**
 * Unit tests for the signup use case.
 * Uses all mock adapters — no real infrastructure required.
 */
import { describe, it, expect } from 'bun:test';
import { SignupUseCase } from '../../../src/application/use-cases/signup.use-case.js';
import {
  createMockUserRepo,
  createMockSessionStore,
  createMockPasswordHasher,
  createMockOtpHasher,
  createMockEmailSender,
  createMockAuditRepo,
  createMockVerificationRepo,
  createMockRateLimiter,
  createMockAuditSubjectMapRepo,
  createMockBreachChecker,
  createMockRbacService,
  makeTestUser,
} from '../../helpers/mocks.js';
import type { IRateLimiter } from '../../../src/ports/outbound/index.js';

function makeSignupUseCase(overrides: {
  userRepoOverrides?: Parameters<typeof createMockUserRepo>[0];
  rateLimiterBlocks?: boolean;
  rateLimiterOverrides?: Partial<IRateLimiter>;
} = {}) {
  const userRepo = createMockUserRepo(overrides.userRepoOverrides);
  const sessionStore = createMockSessionStore();
  const passwordHasher = createMockPasswordHasher();
  const otpHasher = createMockOtpHasher();
  const emailSender = createMockEmailSender();
  const auditRepo = createMockAuditRepo();
  const verificationRepo = createMockVerificationRepo();
  const rateLimiter = createMockRateLimiter(
    overrides.rateLimiterBlocks
      ? { check: async (_key: string, _max: number, _windowMs: number) => ({ allowed: false, remaining: 0, resetAt: new Date() }) }
      : overrides.rateLimiterOverrides ?? {},
  );

  const useCase = new SignupUseCase(
    userRepo,
    passwordHasher,
    otpHasher,
    sessionStore,
    verificationRepo,
    emailSender,
    auditRepo,
    rateLimiter,
    createMockAuditSubjectMapRepo(),
    createMockBreachChecker(),
    {
      signupRateMax: 5,
      signupRateWindowMs: 3600000,
      signupEmailRateMax: 3,
      signupEmailRateWindowMs: 3600000,
      signupIpEmailRateMax: 2,
      signupIpEmailRateWindowMs: 3600000,
    },
    createMockRbacService(),
  );

  return { useCase, userRepo, sessionStore, emailSender, auditRepo, rateLimiter };
}

describe('SignupUseCase', () => {
  const validInput = {
    email: 'new@example.com',
    password: 'MyStr0ng!PassPhrase',
    firstName: 'Alice',
    lastName: 'Smith',
    rememberMe: false,
    userAgent: 'jest-test',
    ipAddress: '127.0.0.1',
  };

  it('creates a user and returns a session on valid signup', async () => {
    const { useCase } = makeSignupUseCase();
    const result = await useCase.execute(validInput);

    expect(result.user.email).toBe('new@example.com');
    expect(result.sessionSecret).toBeString();
    // Session IDs are 32 random bytes base64url-encoded — result is 43 chars
    expect(result.sessionSecret.length).toBeGreaterThanOrEqual(40);
    expect(result.sessionHandle.startsWith('ses_')).toBe(true);
    expect(result.sessionSecret).not.toContain(' ');
  });

  it('throws on duplicate email', async () => {
    const existingUser = makeTestUser({ email: 'new@example.com' });
    const { useCase } = makeSignupUseCase({
      userRepoOverrides: {
        findByEmail: async () => existingUser,
      },
      rateLimiterOverrides: {},
    });

    await expect(useCase.execute(validInput)).rejects.toMatchObject({ code: 'EMAIL_ALREADY_IN_USE' });
  });

  it('throws when rate limited', async () => {
    const { useCase } = makeSignupUseCase({ rateLimiterBlocks: true });
    await expect(useCase.execute(validInput)).rejects.toThrow(/rate|limit|too many/i);
  });

  it('throttles repeated attempts for the same normalized email before uniqueness checks', async () => {
    const checkedKeys: string[] = [];
    const { useCase } = makeSignupUseCase({
      rateLimiterOverrides: {
        check: async (key: string) => {
          checkedKeys.push(key);
          return {
            allowed: !key.startsWith('signup:email:new@example.com'),
            remaining: 0,
            resetAt: new Date(Date.now() + 60000),
          };
        },
      },
    });

    await expect(useCase.execute({ ...validInput, email: 'New@Example.com' })).rejects.toMatchObject({
      code: 'RATE_LIMIT_EXCEEDED',
    });
    expect(checkedKeys).toContain('signup:email:new@example.com');
  });

  it('throttles repeated attempts for the same IP and normalized email pair', async () => {
    const { useCase } = makeSignupUseCase({
      rateLimiterOverrides: {
        check: async (key: string) => ({
          allowed: !key.startsWith('signup:ip-email:127.0.0.1:new@example.com'),
          remaining: 0,
          resetAt: new Date(Date.now() + 60000),
        }),
      },
    });

    await expect(useCase.execute(validInput)).rejects.toMatchObject({
      code: 'RATE_LIMIT_EXCEEDED',
    });
  });

  it('throws on invalid email format', async () => {
    const { useCase } = makeSignupUseCase();
    await expect(
      useCase.execute({ ...validInput, email: 'not-an-email' }),
    ).rejects.toThrow();
  });

  it('throws on weak password', async () => {
    const { useCase } = makeSignupUseCase();
    await expect(
      useCase.execute({ ...validInput, password: 'weak' }),
    ).rejects.toThrow();
  });

  it('creates session with remember-me TTL when requested', async () => {
    const { useCase, sessionStore } = makeSignupUseCase();
    const result = await useCase.execute({ ...validInput, rememberMe: true });

    const validation = await sessionStore.validate(result.sessionSecret);
    expect(validation.valid).toBe(true);
    expect(result.sessionClass).toBe('remembered');
  });
});
