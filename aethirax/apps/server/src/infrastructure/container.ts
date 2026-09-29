/**
 * Dependency Injection Container — manual constructor injection.
 * Wires all adapters to their port interfaces.
 * No IoC framework — just plain TypeScript factories.
 */
import type { Env } from './config/env.js';
import type { ISessionStore, IAuditSubjectMapRepository, IAuditLogRepository, IRateLimiter, IEmailOutboxRepository, IBreachChecker, ISmsSender } from '../ports/outbound/index.js';
import { getPrismaClient } from '../adapters/outbound/persistence/prisma-client.js';
import { PrismaUserRepository } from '../adapters/outbound/persistence/prisma-user.repository.js';
import { PrismaOAuthAccountRepository } from '../adapters/outbound/persistence/prisma-oauth-account.repository.js';
import { PrismaVerificationRepository } from '../adapters/outbound/persistence/prisma-verification.repository.js';
import { PrismaAuditLogRepository } from '../adapters/outbound/persistence/prisma-audit-log.repository.js';
import { SafeAuditLogRepository } from '../adapters/outbound/persistence/safe-audit-log.repository.js';
import { PrismaAuditSubjectMapRepository } from '../adapters/outbound/persistence/prisma-audit-subject-map.repository.js';
import { PrismaMfaFactorRepository } from '../adapters/outbound/persistence/prisma-mfa-factor.repository.js';
import { PrismaSecondFactorInventory } from '../contexts/credential/adapters/persistence/prisma-second-factor-inventory.js';
import { PrismaRecoveryCodeRepository } from '../adapters/outbound/persistence/prisma-recovery-code.repository.js';
import { PrismaRbacRepository } from '../adapters/outbound/persistence/prisma-rbac.repository.js';
import { RbacService } from '../application/services/rbac.service.js';
import { AccountStateService } from '../application/services/account-state.service.js';
import { RedisSessionStore } from '../adapters/outbound/cache/redis-session.store.js';
import { CircuitBreakerSessionStore, createBreakerExec, withBreaker } from '../adapters/outbound/cache/circuit-breaker-session.store.js';
import { VersionRecoveringSessionStore } from '../adapters/outbound/cache/version-recovering-session.store.js';
import {
  RedisRateLimiter,
  RedisLoginAttemptTracker,
  RedisCacheStore,
} from '../adapters/outbound/cache/redis-cache.js';
import { InMemoryRateLimiter } from '../adapters/outbound/cache/in-memory-rate-limiter.js';
import { FailsafeRateLimiter } from '../adapters/outbound/cache/failsafe-rate-limiter.js';
import { RedisPreAuthTokenStore } from '../adapters/outbound/cache/redis-pre-auth-token.store.js';
import { Argon2PasswordHasher } from '../adapters/outbound/security/argon2.hashers.js';
import { HmacOtpHasher } from '../adapters/outbound/security/hmac-otp.hasher.js';
import { HibpBreachChecker } from '../adapters/outbound/security/hibp-breach.checker.js';
import { OtplibTotpService } from '../adapters/outbound/security/totp.service.js';
import { ResendEmailClient } from '../adapters/outbound/notification/resend-email.client.js';
import { PrismaEmailOutboxRepository } from '../adapters/outbound/persistence/prisma-email-outbox.repository.js';
import { AfricasTalkingSmsSender } from '../adapters/outbound/notification/africastalking-sms.sender.js';
import { createOAuthProviderFactory } from '../adapters/outbound/oauth/oauth-providers.js';
import { SocialProviderRegistry } from '../contexts/identity/application/social-provider-registry.js';
import { OAUTH_PROVIDERS } from '../shared/types/index.js';
import { SignupUseCase } from '../application/use-cases/signup.use-case.js';
import { LoginUseCase } from '../application/use-cases/login.use-case.js';
import { LogoutUseCase, LogoutAllUseCase, RevokeSessionUseCase, ListSessionsUseCase, RefreshSessionUseCase } from '../application/use-cases/session.use-cases.js';
import { SendEmailVerificationUseCase, ConfirmEmailVerificationUseCase } from '../application/use-cases/email-verification.use-cases.js';
import { RequestPasswordResetUseCase, ConfirmPasswordResetUseCase, ChangePasswordUseCase } from '../application/use-cases/password.use-cases.js';
import { OAuthAuthorizeUseCase, OAuthCallbackUseCase } from '../application/use-cases/oauth.use-cases.js';
import { SendPhoneVerificationUseCase, ConfirmPhoneVerificationUseCase } from '../application/use-cases/phone-verification.use-cases.js';
import { GetProfileUseCase, UpdateProfileUseCase, UpdatePhoneUseCase, RequestEmailChangeUseCase, CompleteEmailChangeUseCase, ValidateSessionUseCase, HealthCheckUseCase } from '../application/use-cases/profile.use-cases.js';
import { ValidateSessionCookieUseCase } from '../application/use-cases/validate-session-cookie.use-case.js';
import {
  SetupTotpUseCase,
  ActivateTotpUseCase,
  DisableMfaUseCase,
  RegenerateRecoveryCodesUseCase,
  VerifyMfaChallengeUseCase,
  StepUpUseCase,
} from '../application/use-cases/mfa.use-cases.js';
import { isRedisUnavailable, getCircuitBreakerStates, createRedisCircuitBreaker } from './circuit-breaker/index.js';
import { resolveKeyRing } from '../shared/crypto/key-ring.js';
import { OutboxSecurityNotifier } from '../contexts/notification/adapters/outbox-security-notifier.js';
import type { ISecurityNotifier } from '../contexts/notification/ports/security-notifier.port.js';
import { RecoveryEmailService } from '../contexts/identity/application/recovery-email.use-cases.js';
import { PrismaRecoveryEmailRepository } from '../contexts/identity/adapters/persistence/prisma-recovery-email.repository.js';
import { allowAllSensitiveChanges } from '../contexts/identity/ports/sensitive-change-guard.port.js';
import { PrismaStaffAdminRepository } from '../contexts/identity/adapters/persistence/prisma-staff-admin.repository.js';
import { LegalService } from '../contexts/legal/application/legal.service.js';
import { PrismaLegalRepository } from '../contexts/legal/adapters/persistence/prisma-legal.repository.js';
import type { ISecondFactorInventory } from '../contexts/credential/ports/second-factor-inventory.port.js';
import type Redis from 'ioredis';

export interface Container {
  // Use Cases
  signupUseCase: SignupUseCase;
  loginUseCase: LoginUseCase;
  logoutUseCase: LogoutUseCase;
  logoutAllUseCase: LogoutAllUseCase;
  revokeSessionUseCase: RevokeSessionUseCase;
  listSessionsUseCase: ListSessionsUseCase;
  refreshSessionUseCase: RefreshSessionUseCase;
  sendEmailVerificationUseCase: SendEmailVerificationUseCase;
  confirmEmailVerificationUseCase: ConfirmEmailVerificationUseCase;
  requestPasswordResetUseCase: RequestPasswordResetUseCase;
  confirmPasswordResetUseCase: ConfirmPasswordResetUseCase;
  changePasswordUseCase: ChangePasswordUseCase;
  oauthAuthorizeUseCase: OAuthAuthorizeUseCase;
  oauthCallbackUseCase: OAuthCallbackUseCase;
  sendPhoneVerificationUseCase: SendPhoneVerificationUseCase;
  confirmPhoneVerificationUseCase: ConfirmPhoneVerificationUseCase;
  getProfileUseCase: GetProfileUseCase;
  rbacService: RbacService;
  accountStateService: AccountStateService;
  updateProfileUseCase: UpdateProfileUseCase;
  updatePhoneUseCase: UpdatePhoneUseCase;
  requestEmailChangeUseCase: RequestEmailChangeUseCase;
  completeEmailChangeUseCase: CompleteEmailChangeUseCase;
  validateSessionUseCase: ValidateSessionUseCase;
  validateSessionCookieUseCase: ValidateSessionCookieUseCase;
  healthCheckUseCase: HealthCheckUseCase;
  setupTotpUseCase: SetupTotpUseCase;
  activateTotpUseCase: ActivateTotpUseCase;
  disableMfaUseCase: DisableMfaUseCase;
  regenerateRecoveryCodesUseCase: RegenerateRecoveryCodesUseCase;
  verifyMfaChallengeUseCase: VerifyMfaChallengeUseCase;
  stepUpUseCase: StepUpUseCase;
  // Phase 2+ services
  recoveryEmailService: RecoveryEmailService;
  legalService: LegalService;
  securityNotifier: ISecurityNotifier;
  socialProviders: SocialProviderRegistry;
  secondFactorInventory: ISecondFactorInventory;
  staffAdminRepo: PrismaStaffAdminRepository;
  // Infra
  sessionStore: ISessionStore;
  rateLimiter: IRateLimiter;
  auditSubjectMapRepo: IAuditSubjectMapRepository;
  auditRepo: IAuditLogRepository;
  emailOutboxRepo: IEmailOutboxRepository;
}

/**
 * Replaces adapters that reach third-party networks (HIBP, SMS, social
 * identity providers). Used only by tests; production wiring passes nothing.
 */
export interface ContainerOverrides {
  breachChecker?: IBreachChecker;
  smsSender?: ISmsSender;
  oauthProviderFactory?: ReturnType<typeof createOAuthProviderFactory>;
}

export async function createContainer(env: Env, redis: Redis, overrides: ContainerOverrides = {}): Promise<Container> {
  const prisma = getPrismaClient();

  // --- Repositories ---
  const userRepo = new PrismaUserRepository(prisma);
  const oauthAccountRepo = new PrismaOAuthAccountRepository(prisma);
  const verificationRepo = new PrismaVerificationRepository(prisma);
  // Wrapped so fire-and-forget audit writes can never become unhandled
  // rejections (main.ts crashes on those) — see SafeAuditLogRepository.
  const auditRepo = new SafeAuditLogRepository(new PrismaAuditLogRepository(prisma));
  const auditSubjectMapRepo = new PrismaAuditSubjectMapRepository(prisma);
  const mfaFactorRepo = new PrismaMfaFactorRepository(prisma);
  const secondFactorInventory = new PrismaSecondFactorInventory(prisma);
  const recoveryCodeRepo = new PrismaRecoveryCodeRepository(prisma);

  // --- Cache ---
  // One breaker for every Redis-backed adapter: failures anywhere trip the
  // same circuit, and every caller fails closed (503) while it is open.
  const redisExec = createBreakerExec(createRedisCircuitBreaker({
    failureThreshold: env.CB_FAILURE_THRESHOLD,
    resetTimeoutMs: env.CB_RESET_TIMEOUT_MS,
    callTimeoutMs: env.CB_CALL_TIMEOUT_MS,
  }));
  // Redis-only session store, failing closed through the circuit breaker.
  // The version-recovering decorator re-seeds a lost revoke-all counter from
  // its durable DB copy (read only on a Redis miss).
  const sessionStore: ISessionStore = new VersionRecoveringSessionStore(
    new CircuitBreakerSessionStore(new RedisSessionStore(redis), redisExec),
    async (userId) => (await userRepo.findById(userId))?.sessionVersion ?? null,
  );
  // Priority 8: auth endpoints (login/signup/password-reset/OTP) never fail
  // open. When Redis looks unavailable, checks route to a stricter
  // per-instance in-memory limiter instead of disabling rate limiting.
  const rateLimiter: IRateLimiter = new FailsafeRateLimiter(
    withBreaker(new RedisRateLimiter(redis), redisExec),
    new InMemoryRateLimiter(),
    isRedisUnavailable,
  );
  const rbacService = new RbacService(new PrismaRbacRepository(prisma), undefined, {
    onAccountStateChanged: async (userId, { revokeSessions }) => {
      await accountStateService.invalidate(userId);
      if (revokeSessions) {
        await sessionStore.incrementUserSessionVersion(userId);
        await sessionStore.revokeAll(userId);
      }
    },
  });
  const loginTracker = withBreaker(new RedisLoginAttemptTracker(redis), redisExec);
  const cacheStore = withBreaker(new RedisCacheStore(redis), redisExec);
  const preAuthTokenStore = withBreaker(new RedisPreAuthTokenStore(redis), redisExec);
  const accountStateService = new AccountStateService(cacheStore, rbacService);

  // --- Security ---
  const argon2Config = {
    memoryCost: env.ARGON2_MEMORY_COST,
    timeCost: env.ARGON2_TIME_COST,
    parallelism: env.ARGON2_PARALLELISM,
  };
  const passwordHasher = new Argon2PasswordHasher(argon2Config);
  const cookieKeyRing = resolveKeyRing({
    ringJson: env.COOKIE_KEY_RING,
    currentSecret: env.COOKIE_SECRET,
    previousSecret: env.COOKIE_SECRET_PREVIOUS,
  });
  const otpHmacKeyRing = resolveKeyRing({
    ringJson: env.OTP_HMAC_KEY_RING,
    currentSecret: env.OTP_HMAC_SECRET,
  });
  const recoveryCodeKeyRing = resolveKeyRing({
    ringJson: env.RECOVERY_CODE_HMAC_KEY_RING,
    currentSecret: env.RECOVERY_CODE_HMAC_SECRET,
  });
  const totpEncryptionKeyRing = resolveKeyRing({
    ringJson: env.TOTP_ENCRYPTION_KEY_RING ?? env.ENCRYPTION_KEY_RING,
    currentSecret: env.ENCRYPTION_KEY,
  });
  const outboxPayloadKeyRing = resolveKeyRing({
    ringJson: env.OUTBOX_PAYLOAD_KEY_RING,
    currentSecret: env.OUTBOX_PAYLOAD_ENCRYPTION_KEY ?? env.ENCRYPTION_KEY,
  });
  // OTPs are HMAC-SHA256 hashed with a versioned key (kid stored per row).
  const otpHasher = new HmacOtpHasher(otpHmacKeyRing);
  const breachChecker = overrides.breachChecker ?? new HibpBreachChecker(cacheStore);
  // Priority 11: distinct secret from OTP_HMAC_SECRET — recovery codes
  // bypass the second factor entirely.
  const recoveryCodeHasher = new HmacOtpHasher(recoveryCodeKeyRing);
  const totpService = new OtplibTotpService(env.MFA_TOTP_ISSUER);

  // --- Notification ---
  // Priority 13: the only email path. ResendEmailClient enqueues into
  // email_outbox; EmailOutboxWorker (started in main.ts) delivers via
  // Resend asynchronously, with retry/backoff and SKIP LOCKED concurrency.
  const emailOutboxRepo = new PrismaEmailOutboxRepository(prisma);
  const emailSender = new ResendEmailClient(emailOutboxRepo, outboxPayloadKeyRing);
  const securityNotifier = new OutboxSecurityNotifier(emailOutboxRepo);

  const smsSender = overrides.smsSender ?? new AfricasTalkingSmsSender({
    apiKey: env.AT_API_KEY,
    username: env.AT_USERNAME,
    ...(env.AT_SENDER_ID && { senderId: env.AT_SENDER_ID }),
  });

  // --- OAuth ---
  const legacyProviderFactory = overrides.oauthProviderFactory ?? createOAuthProviderFactory(
    {
      clientId: env.GOOGLE_CLIENT_ID,
      clientSecret: env.GOOGLE_CLIENT_SECRET,
      redirectUri: env.GOOGLE_REDIRECT_URI,
    },
    {
      clientId: env.GITHUB_CLIENT_ID,
      clientSecret: env.GITHUB_CLIENT_SECRET,
      redirectUri: env.GITHUB_REDIRECT_URI,
    },
  );  // Common provider port + registry (§6.6); kill-switch hook wired in Phase 10.
  const socialProviders = new SocialProviderRegistry(OAUTH_PROVIDERS.map((name) => legacyProviderFactory(name)));
  const oauthProviderFactory = socialProviders.resolve;


  // --- Rate limit config ---
  const rateLimitConfig = {
    loginRateMax: env.RATE_LIMIT_LOGIN_MAX,
    loginRateWindowMs: env.RATE_LIMIT_LOGIN_WINDOW_MS,
    signupRateMax: env.RATE_LIMIT_SIGNUP_MAX,
    signupRateWindowMs: env.RATE_LIMIT_SIGNUP_WINDOW_MS,
    signupEmailRateMax: env.RATE_LIMIT_SIGNUP_EMAIL_MAX,
    signupEmailRateWindowMs: env.RATE_LIMIT_SIGNUP_EMAIL_WINDOW_MS,
    signupIpEmailRateMax: env.RATE_LIMIT_SIGNUP_IP_EMAIL_MAX,
    signupIpEmailRateWindowMs: env.RATE_LIMIT_SIGNUP_IP_EMAIL_WINDOW_MS,
    resetRateMax: env.RATE_LIMIT_PASSWORD_RESET_MAX,
    resetRateWindowMs: env.RATE_LIMIT_PASSWORD_RESET_WINDOW_MS,
    verifyEmailRateMax: env.RATE_LIMIT_VERIFY_EMAIL_MAX,
    verifyEmailRateWindowMs: env.RATE_LIMIT_VERIFY_EMAIL_WINDOW_MS,
    verifyPhoneRateMax: env.RATE_LIMIT_VERIFY_PHONE_MAX,
    verifyPhoneRateWindowMs: env.RATE_LIMIT_VERIFY_PHONE_WINDOW_MS,
  };

  // --- Use Cases ---
  const signupUseCase = new SignupUseCase(
    userRepo, passwordHasher, otpHasher, sessionStore,
    verificationRepo, emailSender, auditRepo, rateLimiter, auditSubjectMapRepo, breachChecker,
    {
      signupRateMax: rateLimitConfig.signupRateMax,
      signupRateWindowMs: rateLimitConfig.signupRateWindowMs,
      signupEmailRateMax: rateLimitConfig.signupEmailRateMax,
      signupEmailRateWindowMs: rateLimitConfig.signupEmailRateWindowMs,
      signupIpEmailRateMax: rateLimitConfig.signupIpEmailRateMax,
      signupIpEmailRateWindowMs: rateLimitConfig.signupIpEmailRateWindowMs,
      sessionTtlDays: env.SESSION_TTL_DAYS,
      rememberMeTtlDays: env.SESSION_REMEMBER_TTL_DAYS,
    },
    rbacService,
  );

  const loginUseCase = new LoginUseCase(
    userRepo, passwordHasher, sessionStore, auditRepo, loginTracker, rateLimiter, preAuthTokenStore,
    {
      loginRateMax: rateLimitConfig.loginRateMax,
      loginRateWindowMs: rateLimitConfig.loginRateWindowMs,
      ipAccountRateMax: env.RATE_LIMIT_LOGIN_IP_ACCOUNT_MAX,
      ipAccountRateWindowMs: env.RATE_LIMIT_LOGIN_IP_ACCOUNT_WINDOW_MS,
      sessionTtlDays: env.SESSION_TTL_DAYS,
      rememberMeTtlDays: env.SESSION_REMEMBER_TTL_DAYS,
    },
    rbacService,
  );

  const logoutUseCase = new LogoutUseCase(sessionStore, auditRepo);
  const logoutAllUseCase = new LogoutAllUseCase(sessionStore, auditRepo, userRepo);
  const revokeSessionUseCase = new RevokeSessionUseCase(sessionStore, auditRepo);
  const listSessionsUseCase = new ListSessionsUseCase(sessionStore);
  const refreshSessionUseCase = new RefreshSessionUseCase(sessionStore);

  const sendEmailVerificationUseCase = new SendEmailVerificationUseCase(
    userRepo, verificationRepo, emailSender, auditRepo, rateLimiter, otpHasher,
    { verifyEmailRateMax: rateLimitConfig.verifyEmailRateMax, verifyEmailRateWindowMs: rateLimitConfig.verifyEmailRateWindowMs },
  );

  const confirmEmailVerificationUseCase = new ConfirmEmailVerificationUseCase(
    verificationRepo, auditRepo, otpHasher, cacheStore, sessionStore,
  );

  const requestPasswordResetUseCase = new RequestPasswordResetUseCase(
    userRepo, verificationRepo, emailSender, auditRepo, rateLimiter, otpHasher,
    { resetRateMax: rateLimitConfig.resetRateMax, resetRateWindowMs: rateLimitConfig.resetRateWindowMs },
  );

  const confirmPasswordResetUseCase = new ConfirmPasswordResetUseCase(
    userRepo, verificationRepo, sessionStore, auditRepo, passwordHasher, otpHasher, cacheStore, breachChecker,
  );

  const changePasswordUseCase = new ChangePasswordUseCase(
    userRepo, passwordHasher, sessionStore, auditRepo, breachChecker,
    { sessionTtlDays: env.SESSION_TTL_DAYS },
  );

  const oauthAuthorizeUseCase = new OAuthAuthorizeUseCase(cacheStore, oauthProviderFactory);

  const oauthCallbackUseCase = new OAuthCallbackUseCase(
    userRepo, oauthAccountRepo, sessionStore, auditRepo, cacheStore, oauthProviderFactory,
    { sessionTtlDays: env.SESSION_TTL_DAYS },
    preAuthTokenStore, rbacService,
  );

  const sendPhoneVerificationUseCase = new SendPhoneVerificationUseCase(
    userRepo, verificationRepo, smsSender, auditRepo, rateLimiter, otpHasher,
    { verifyPhoneRateMax: rateLimitConfig.verifyPhoneRateMax, verifyPhoneRateWindowMs: rateLimitConfig.verifyPhoneRateWindowMs },
  );

  const confirmPhoneVerificationUseCase = new ConfirmPhoneVerificationUseCase(
    verificationRepo, auditRepo, otpHasher, cacheStore,
  );

  const getProfileUseCase = new GetProfileUseCase(userRepo, oauthAccountRepo, rbacService);
  const updateProfileUseCase = new UpdateProfileUseCase(userRepo, auditRepo, rbacService);
  const updatePhoneUseCase = new UpdatePhoneUseCase(userRepo, auditRepo);
  const requestEmailChangeUseCase = new RequestEmailChangeUseCase(
    userRepo, passwordHasher, auditRepo, verificationRepo, emailSender, otpHasher,
  );
  const completeEmailChangeUseCase = new CompleteEmailChangeUseCase(
    userRepo, verificationRepo, auditRepo, otpHasher, cacheStore, sessionStore,
    { sessionTtlDays: env.SESSION_TTL_DAYS },
  );
  const validateSessionUseCase = new ValidateSessionUseCase(sessionStore, userRepo);
  const validateSessionCookieUseCase = new ValidateSessionCookieUseCase(
    sessionStore,
    cookieKeyRing,
    env.SESSION_TTL_DAYS * 24 * 60 * 60,
    undefined,
  );

  const setupTotpUseCase = new SetupTotpUseCase(
    userRepo, mfaFactorRepo, totpService, auditRepo, totpEncryptionKeyRing,
  );
  const activateTotpUseCase = new ActivateTotpUseCase(
    userRepo, mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher, cacheStore, auditRepo, totpEncryptionKeyRing,
  );
  const disableMfaUseCase = new DisableMfaUseCase(userRepo, mfaFactorRepo, recoveryCodeRepo, auditRepo, secondFactorInventory);
  const regenerateRecoveryCodesUseCase = new RegenerateRecoveryCodesUseCase(userRepo, recoveryCodeRepo, recoveryCodeHasher, auditRepo);
  const verifyMfaChallengeUseCase = new VerifyMfaChallengeUseCase(
    userRepo, mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher, preAuthTokenStore,
    cacheStore, sessionStore, auditRepo, totpEncryptionKeyRing,
    { sessionTtlDays: env.SESSION_TTL_DAYS, rememberMeTtlDays: env.SESSION_REMEMBER_TTL_DAYS },
  );
  const stepUpUseCase = new StepUpUseCase(
    userRepo, passwordHasher, mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher,
    cacheStore, sessionStore, auditRepo, totpEncryptionKeyRing,
  );

  // --- Phase 2: identity & legal ---
  const recoveryEmailService = new RecoveryEmailService(
    userRepo, new PrismaRecoveryEmailRepository(prisma), verificationRepo, otpHasher, emailSender,
    securityNotifier, auditRepo, rateLimiter, cacheStore, allowAllSensitiveChanges,
  );
  const legalService = new LegalService(new PrismaLegalRepository(prisma), auditRepo);
  const staffAdminRepo = new PrismaStaffAdminRepository(prisma);

  const healthCheckUseCase = new HealthCheckUseCase(
    async () => {
      const result = await redis.ping();
      return result === 'PONG';
    },
    async () => {
      await prisma.$queryRaw`SELECT 1`;
      return true;
    },
    getCircuitBreakerStates,
    isRedisUnavailable,
  );

  return {
    signupUseCase, loginUseCase, logoutUseCase, logoutAllUseCase,
    revokeSessionUseCase, listSessionsUseCase, refreshSessionUseCase,
    sendEmailVerificationUseCase, confirmEmailVerificationUseCase,
    requestPasswordResetUseCase, confirmPasswordResetUseCase, changePasswordUseCase,
    oauthAuthorizeUseCase, oauthCallbackUseCase,
    sendPhoneVerificationUseCase, confirmPhoneVerificationUseCase,
    getProfileUseCase, updateProfileUseCase, updatePhoneUseCase, requestEmailChangeUseCase, completeEmailChangeUseCase, rbacService, accountStateService,
    validateSessionUseCase, validateSessionCookieUseCase, healthCheckUseCase, sessionStore, rateLimiter, auditRepo, auditSubjectMapRepo, emailOutboxRepo,
    setupTotpUseCase, activateTotpUseCase, disableMfaUseCase, regenerateRecoveryCodesUseCase,
    verifyMfaChallengeUseCase, stepUpUseCase,
    recoveryEmailService, legalService, securityNotifier, socialProviders, secondFactorInventory, staffAdminRepo,
  };
}
