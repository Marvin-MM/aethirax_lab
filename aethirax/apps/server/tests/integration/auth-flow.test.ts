/**
 * Integration tests: full auth flow.
 *
 * Requires Docker services (see docker-compose.yml):
 *   docker compose up -d postgres redis
 *
 * These tests run against the REAL database and Redis.
 * They use a dedicated test schema to avoid contaminating dev data.
 *
 * Run with: bun test tests/integration
 */
import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import Redis from 'ioredis';
import { SignupUseCase } from '../../src/application/use-cases/signup.use-case.js';
import { LoginUseCase } from '../../src/application/use-cases/login.use-case.js';
import { LogoutUseCase } from '../../src/application/use-cases/session.use-cases.js';
import { getPrismaClient, disconnectPrisma } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { PrismaUserRepository } from '../../src/adapters/outbound/persistence/prisma-user.repository.js';
import { PrismaAuditLogRepository } from '../../src/adapters/outbound/persistence/prisma-audit-log.repository.js';
import { PrismaAuditSubjectMapRepository } from '../../src/adapters/outbound/persistence/prisma-audit-subject-map.repository.js';
import { RedisSessionStore } from '../../src/adapters/outbound/cache/redis-session.store.js';
import { RedisRateLimiter, RedisLoginAttemptTracker } from '../../src/adapters/outbound/cache/redis-cache.js';
import { Argon2PasswordHasher } from '../../src/adapters/outbound/security/argon2.hashers.js';
import { HmacOtpHasher } from '../../src/adapters/outbound/security/hmac-otp.hasher.js';
import { createMockEmailSender, createMockVerificationRepo, createMockBreachChecker, createMockPreAuthTokenStore, createMockRbacService } from '../helpers/mocks.js';

// Integration test environment — never use production DATABASE_URL
const TEST_REDIS_URL = process.env['REDIS_URL'] as string; // forced to the test Redis db by tests/setup/test-env.ts
const TEST_EMAIL = `integration-${Date.now()}@test.com`;
const TEST_PASSWORD = 'Int3gr@tion!Pass';

let redis: Redis;
let signupUseCase: SignupUseCase;
let loginUseCase: LoginUseCase;
let logoutUseCase: LogoutUseCase;
let createdSessionId: string;
let createdUserId: string;

beforeAll(async () => {
  redis = new Redis(TEST_REDIS_URL, { lazyConnect: true });
  await redis.connect();

  const prisma = getPrismaClient();
  const userRepo = new PrismaUserRepository(prisma);
  const auditRepo = new PrismaAuditLogRepository(prisma);
  const auditSubjectMapRepo = new PrismaAuditSubjectMapRepository(prisma);
  // Use mock verification repo so tests don't need SMTP
  const verificationRepo = createMockVerificationRepo() as ReturnType<typeof createMockVerificationRepo>;
  const sessionStore = new RedisSessionStore(redis);
  const rateLimiter = new RedisRateLimiter(redis);
  const loginTracker = new RedisLoginAttemptTracker(redis);

  const argon2Config = { memoryCost: 8192, timeCost: 1, parallelism: 1 }; // Fast for tests
  const passwordHasher = new Argon2PasswordHasher(argon2Config);
  const otpHasher = new HmacOtpHasher('integration-test-otp-hmac-secret-32-chars');
  const emailSender = createMockEmailSender();

  signupUseCase = new SignupUseCase(
    userRepo, passwordHasher, otpHasher, sessionStore,
    verificationRepo as never, emailSender, auditRepo, rateLimiter, auditSubjectMapRepo, createMockBreachChecker(),
    {
      signupRateMax: 100,
      signupRateWindowMs: 3600000,
      signupEmailRateMax: 100,
      signupEmailRateWindowMs: 3600000,
      signupIpEmailRateMax: 100,
      signupIpEmailRateWindowMs: 3600000,
      sessionTtlDays: 7,
      rememberMeTtlDays: 30,
    },
    createMockRbacService(),
  );

  loginUseCase = new LoginUseCase(
    userRepo, passwordHasher, sessionStore, auditRepo, loginTracker, rateLimiter, createMockPreAuthTokenStore(),
    { loginRateMax: 100, loginRateWindowMs: 900000, ipAccountRateMax: 100, ipAccountRateWindowMs: 900000, sessionTtlDays: 7, rememberMeTtlDays: 30 },
    createMockRbacService(),
  );

  logoutUseCase = new LogoutUseCase(sessionStore, auditRepo);
});

afterAll(async () => {
  // Clean up test user if created
  if (createdUserId) {
    try {
      const prisma = getPrismaClient();
      await prisma.auditLog.deleteMany({ where: { user_id: createdUserId } });
      await prisma.emailVerification.deleteMany({ where: { user_id: createdUserId } });
      await prisma.phoneVerification.deleteMany({ where: { user_id: createdUserId } });
      await prisma.user.delete({ where: { id: createdUserId } });
    } catch {
      // Best-effort cleanup
    }
  }

  await redis.quit();
  await disconnectPrisma();
});

describe('Auth flow integration', () => {
  it('signs up a new user and receives a session ID', async () => {
    const result = await signupUseCase.execute({
      email: TEST_EMAIL,
      password: TEST_PASSWORD,
      firstName: 'Integration',
      lastName: 'Test',
      rememberMe: false,
      userAgent: 'integration-test',
      ipAddress: '127.0.0.1',
    });

    expect(result.sessionId).toBeString();
    expect(result.user.email).toBe(TEST_EMAIL);
    createdSessionId = result.sessionId;
    createdUserId = result.user.id;
  });

  it('rejects duplicate signup with the same email', async () => {
    await expect(
      signupUseCase.execute({
        email: TEST_EMAIL,
        password: TEST_PASSWORD,
        firstName: 'Dup',
        lastName: 'User',
        rememberMe: false,
        userAgent: 'integration-test',
        ipAddress: '127.0.0.1',
      }),
    ).rejects.toThrow(/already/i);
  });

  it('logs in with correct credentials and gets a new session', async () => {
    const result = await loginUseCase.execute({
      email: TEST_EMAIL,
      password: TEST_PASSWORD,
      rememberMe: false,
      userAgent: 'integration-test',
      ipAddress: '127.0.0.1',
    });

    if (result.mfaRequired) throw new Error('expected a session, not an MFA challenge');
    expect(result.sessionId).toBeString();
    expect(result.user.email).toBe(TEST_EMAIL);
    // Update the session to use for the logout test
    createdSessionId = result.sessionId;
  });

  it('rejects login with wrong password', async () => {
    await expect(
      loginUseCase.execute({
        email: TEST_EMAIL,
        password: 'WrongPass!999',
        rememberMe: false,
        userAgent: 'integration-test',
        ipAddress: '127.0.0.1',
      }),
    ).rejects.toThrow(/invalid|credential/i);
  });

  it('logs out and invalidates the session in Redis', async () => {
    await expect(
      logoutUseCase.execute({
        sessionId: createdSessionId,
        userId: createdUserId,
        ipAddress: '127.0.0.1',
        userAgent: 'integration-test',
      }),
    ).resolves.toBeUndefined();

    // Verify session is gone from Redis
    const sessionStore = new RedisSessionStore(redis);
    const session = await sessionStore.findById(createdSessionId);
    expect(session).toBeNull();
  });

  it('progressive backoff (Priority 8): repeated failures escalate but eventually allow login again', async () => {
    const tracker = new RedisLoginAttemptTracker(redis);
    await tracker.reset(TEST_EMAIL);

    // First few failures (at/under LOGIN_BACKOFF_THRESHOLD) must not lock.
    await tracker.increment(TEST_EMAIL);
    await tracker.increment(TEST_EMAIL);
    await tracker.increment(TEST_EMAIL);
    expect(await tracker.isLocked(TEST_EMAIL)).toBe(false);

    // One more failure crosses the threshold — backoff kicks in.
    await tracker.increment(TEST_EMAIL);
    expect(await tracker.isLocked(TEST_EMAIL)).toBe(true);

    // It is never a permanent lock — resetting (e.g. after a correct
    // password) clears it immediately, proving the victim isn't
    // permanently denied.
    await tracker.reset(TEST_EMAIL);
    expect(await tracker.isLocked(TEST_EMAIL)).toBe(false);
  });
});
