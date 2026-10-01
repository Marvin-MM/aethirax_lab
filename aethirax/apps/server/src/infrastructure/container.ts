/**
 * Dependency Injection Container — manual constructor injection.
 * Wires all adapters to their port interfaces.
 * No IoC framework — just plain TypeScript factories.
 */
import type { Env } from './config/env.js';
import type { IAuditSubjectMapRepository, IAuditLogRepository, IRateLimiter, IEmailOutboxRepository, IBreachChecker, ISmsSender, IUserRepository, IRecoveryCodeRepository } from '../ports/outbound/index.js';
import { getPrismaClient } from '../adapters/outbound/persistence/prisma-client.js';
import { PrismaUnitOfWork, withAmbientTransaction } from '../adapters/outbound/persistence/prisma-unit-of-work.js';
import { UnitOfWorkAuditLogRepository } from '../adapters/outbound/persistence/unit-of-work-audit-log.repository.js';
import type { IRecoveryRequestRepository } from '../contexts/recovery/ports/recovery.ports.js';
import type { IUnitOfWork } from '../contexts/platform/ports/unit-of-work.port.js';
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
import { createBreakerExec, withBreaker } from '../adapters/outbound/cache/redis-breaker.js';
import { REDIS_KEY_PREFIX } from '../adapters/outbound/cache/redis-client.js';
import { RedisSsoSessionStore } from '../contexts/session/adapters/persistence/redis-sso-session.store.js';
import { SessionService } from '../contexts/session/application/session.service.js';
import { UaParserDeviceParser } from '../contexts/session/adapters/device-parser.js';
import { MaxmindGeoIp, noGeoIp } from '../contexts/session/adapters/geoip.js';
import { SessionCookies } from '../contexts/session/adapters/http/session-cookies.js';
import type { SessionClassPolicy } from '../contexts/session/domain/session-class.js';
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
import { LogoutUseCase, LogoutAllUseCase, RevokeSessionUseCase, ListSessionsUseCase } from '../application/use-cases/session.use-cases.js';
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
import { resolveKeyRing, type KeyLike } from '../shared/crypto/key-ring.js';
import { OutboxSecurityNotifier } from '../contexts/notification/adapters/outbox-security-notifier.js';
import type { ISecurityNotifier } from '../contexts/notification/ports/security-notifier.port.js';
import { RecoveryEmailService } from '../contexts/identity/application/recovery-email.use-cases.js';
import { PrismaRecoveryEmailRepository } from '../contexts/identity/adapters/persistence/prisma-recovery-email.repository.js';
import { PrismaStaffAdminRepository } from '../contexts/identity/adapters/persistence/prisma-staff-admin.repository.js';
import { LegalService } from '../contexts/legal/application/legal.service.js';
import { PrismaLegalRepository } from '../contexts/legal/adapters/persistence/prisma-legal.repository.js';
import type { ISecondFactorInventory } from '../contexts/credential/ports/second-factor-inventory.port.js';
import { PasswordAuthenticator } from '../contexts/credential/application/password-authenticator.js';
import { SecondFactorVerifier } from '../contexts/credential/application/second-factor-verifier.js';
import { InteractionService } from '../contexts/oidc/application/interaction.service.js';
import { SignInFlow } from '../contexts/oidc/application/sign-in-flow.js';
import { RedisInteractionStore } from '../contexts/oidc/adapters/persistence/redis-interaction.store.js';
import { wireOidc, type OidcServices } from './wiring/oidc.js';
import { wireLifecycle, type LifecycleServices } from './wiring/lifecycle.js';
import { wireEvents, type EventServices } from './wiring/events.js';
import { PrismaIdempotencyStore } from '../contexts/platform/adapters/persistence/prisma-idempotency.store.js';
import { MaxmindGeoClassifier, MetricsAuditLogRepository } from './observability/security-metrics.js';
import { KillSwitchService } from '../contexts/platform/application/kill-switch.service.js';
import { PrismaKillSwitchRepository } from '../contexts/platform/adapters/persistence/prisma-kill-switch.repository.js';
import { KillSwitchedEmailSender } from '../contexts/platform/adapters/kill-switched-email-sender.js';
import { BotProtectionService } from '../contexts/platform/application/bot-protection.service.js';
import { TurnstileVerifier } from '../contexts/platform/adapters/turnstile-verifier.js';
import { PrismaAdminQueries } from '../contexts/admin/adapters/persistence/prisma-admin-queries.js';
import type { IAdminQueries } from '../contexts/admin/ports/admin-queries.port.js';
import { AuditChainVerifier } from '../contexts/audit/application/audit-chain-verifier.js';
import { logger } from './logger.js';
import { PrismaAuditChainReader } from '../contexts/audit/adapters/persistence/prisma-audit-chain.reader.js';
import type { IIdempotencyStore } from '../contexts/platform/ports/idempotency.port.js';
import { AccountApiService } from '../contexts/account/application/account-api.service.js';
import { PrismaAccountActivityRepository } from '../contexts/account/adapters/persistence/prisma-account-activity.repository.js';
import { SecurityCodeService } from '../contexts/recovery/application/security-code.service.js';
import { PrismaRecoveryRequestRepository, PrismaSecurityCodeRepository } from '../contexts/recovery/adapters/persistence/prisma-recovery.repositories.js';
import { RecoveryAwareChangeGuard } from '../contexts/recovery/application/recovery-aware-change-guard.js';
import { PasskeyService } from '../contexts/credential/application/passkey.service.js';
import { PrismaPasskeyRepository } from '../contexts/credential/adapters/persistence/prisma-passkey.repository.js';
import { RedisWebAuthnChallengeStore } from '../contexts/credential/adapters/persistence/redis-webauthn-challenge.store.js';
import type Redis from 'ioredis';
import { getSuperadminEmails, getSuperadminUserIds } from './config/env.js';

export interface Container {
  // Use Cases
  signupUseCase: SignupUseCase;
  loginUseCase: LoginUseCase;
  logoutUseCase: LogoutUseCase;
  logoutAllUseCase: LogoutAllUseCase;
  revokeSessionUseCase: RevokeSessionUseCase;
  listSessionsUseCase: ListSessionsUseCase;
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
  // Phase 3: hosted sign-in
  interactionService: InteractionService;
  signInFlow: SignInFlow;
  passwordAuthenticator: PasswordAuthenticator;
  secondFactorVerifier: SecondFactorVerifier;
  passkeyService: PasskeyService;
  internalApiKeyRing: KeyLike;
  userRepo: IUserRepository;
  /** §12.1 unit of work (repositories join it automatically). */
  uow: IUnitOfWork;
  recoveryCodeRepo: IRecoveryCodeRepository;
  // Phase 4: OIDC provider
  oidc: OidcServices;
  // Phase 6: account lifecycle
  lifecycle: LifecycleServices;
  // Phase 7: Account API
  accountApiService: AccountApiService;
  recoveryRequestRepo: IRecoveryRequestRepository;
  // Phase 8: events
  events: EventServices;
  // Phase 9+: idempotency for mutating calls
  idempotencyStore: IIdempotencyStore;
  // Phase 10: audit hash chain, kill switches
  auditChainVerifier: AuditChainVerifier;
  killSwitches: KillSwitchService;
  botProtection: BotProtectionService;
  adminQueries: IAdminQueries;
  // Sessions
  sessionService: SessionService;
  sessionCookies: SessionCookies;
  sessionClassPolicy: SessionClassPolicy;
  cookieKeyRing: KeyLike;
  csrfKeyRing: KeyLike;
  // Infra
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
  const basePrisma = getPrismaClient();
  // §12.1: repositories join the open unit of work (one transaction for a
  // change and the outbox rows it causes); outside one they use the pool.
  const uow = new PrismaUnitOfWork(basePrisma);
  const prisma = withAmbientTransaction(basePrisma);

  // --- Repositories ---
  const userRepo = new PrismaUserRepository(prisma);
  const oauthAccountRepo = new PrismaOAuthAccountRepository(prisma);
  const verificationRepo = new PrismaVerificationRepository(prisma);
  // Wrapped so fire-and-forget audit writes can never become unhandled
  // rejections (main.ts crashes on those) — see SafeAuditLogRepository.
  // GeoIP (optional): session locations and failed-login metrics by country/ASN.
  const geoIp = env.GEOIP_DB_PATH ? await MaxmindGeoIp.open(env.GEOIP_DB_PATH) : noGeoIp;
  // §14.7: security metrics are derived from the audit stream.
  // Inside a unit of work, audit rows (and their metrics) are written after
  // the commit — see UnitOfWorkAuditLogRepository.
  const auditRepo = new UnitOfWorkAuditLogRepository(
    new MetricsAuditLogRepository(
      new SafeAuditLogRepository(new PrismaAuditLogRepository(basePrisma)),
      await MaxmindGeoClassifier.create((ip) => geoIp.lookup(ip)?.country ?? null, env.GEOIP_ASN_DB_PATH),
    ),
    uow,
  );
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
  // SSO sessions (§7): Redis-only, failing closed through the breaker. The
  // revoke-all counter is re-seeded from its durable DB copy only on a miss.
  const sessionClassPolicy: SessionClassPolicy = {
    standard: { idleSeconds: env.SESSION_STANDARD_IDLE_SECONDS, absoluteSeconds: env.SESSION_STANDARD_ABSOLUTE_SECONDS },
    remembered: { idleSeconds: env.SESSION_REMEMBERED_IDLE_SECONDS, absoluteSeconds: env.SESSION_REMEMBERED_ABSOLUTE_SECONDS },
    admin: { idleSeconds: env.SESSION_ADMIN_IDLE_SECONDS, absoluteSeconds: env.SESSION_ADMIN_ABSOLUTE_SECONDS },
  };
  const sessionService = new SessionService(
    withBreaker(new RedisSsoSessionStore(redis, REDIS_KEY_PREFIX), redisExec),
    sessionClassPolicy,
    {
      loadDurableVersion: async (userId) => (await userRepo.findById(userId))?.sessionVersion ?? null,
      saveDurableVersion: async (userId, version) => { await userRepo.update(userId, { sessionVersion: version }); },
      device: new UaParserDeviceParser(),
      geo: geoIp,
      migrateLegacyRecords: env.SESSION_LEGACY_RECORD_MIGRATION,
    },
  );
  // Priority 8: auth endpoints (login/signup/password-reset/OTP) never fail
  // open. When Redis looks unavailable, checks route to a stricter
  // per-instance in-memory limiter instead of disabling rate limiting.
  const rateLimiter: IRateLimiter = new FailsafeRateLimiter(
    withBreaker(new RedisRateLimiter(redis), redisExec),
    new InMemoryRateLimiter(),
    isRedisUnavailable,
  );
  const rbacService = new RbacService(new PrismaRbacRepository(prisma), { emails: getSuperadminEmails(), userIds: getSuperadminUserIds() }, {
    onAccountStateChanged: async (userId, { revokeSessions }) => {
      await accountStateService.invalidate(userId);
      if (revokeSessions) await sessionService.revokeAll(userId, 'account_state_change');
    },
  });
  const loginTracker = withBreaker(new RedisLoginAttemptTracker(redis), redisExec);
  const cacheStore = withBreaker(new RedisCacheStore(redis), redisExec);
  // §14.5: kill switches (Redis-cached, audited).
  const killSwitches = new KillSwitchService(new PrismaKillSwitchRepository(prisma), cacheStore, auditRepo);
  // §14.1: adaptive bot protection (Turnstile when configured).
  const botProtection = new BotProtectionService({
    verifier: env.TURNSTILE_SECRET_KEY
      ? new TurnstileVerifier({ secretKey: env.TURNSTILE_SECRET_KEY, ...(env.TURNSTILE_VERIFY_URL && { verifyUrl: env.TURNSTILE_VERIFY_URL }) })
      : null,
    cache: cacheStore,
    rateLimiter,
    features: killSwitches,
    audit: auditRepo,
    config: {
      ipFailureThreshold: env.BOT_IP_FAILURE_THRESHOLD,
      accountFailureThreshold: env.BOT_ACCOUNT_FAILURE_THRESHOLD,
      velocityThreshold: env.BOT_VELOCITY_THRESHOLD,
      fallbackMax: env.BOT_FALLBACK_MAX,
    },
  });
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
  const csrfKeyRing = resolveKeyRing({
    ringJson: env.CSRF_KEY_RING,
    currentSecret: env.CSRF_SIGNING_KEY,
    previousSecret: env.CSRF_SIGNING_KEY_PREVIOUS,
  });
  const sessionCookies = new SessionCookies({
    publicOrigin: env.PUBLIC_ORIGIN,
    classPolicy: sessionClassPolicy,
    cookieKeyRing,
    csrfKeyRing,
    legacy: {
      enabled: env.LEGACY_DIRECT_AUTH_API_ENABLED,
      name: env.COOKIE_NAME,
      domain: env.COOKIE_DOMAIN,
      sameSite: env.COOKIE_SAMESITE,
      secure: env.NODE_ENV !== 'development',
    },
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
  const emailSender = new KillSwitchedEmailSender(new ResendEmailClient(emailOutboxRepo, outboxPayloadKeyRing), killSwitches);
  // Phase 6: every security notification carries a 12-digit report code.
  const securityCodes = new SecurityCodeService(
    new PrismaSecurityCodeRepository(prisma),
    resolveKeyRing({ ringJson: env.REPORT_CODE_HMAC_KEY_RING, currentSecret: env.REPORT_CODE_HMAC_SECRET }),
  );
  const securityNotifier = new OutboxSecurityNotifier(emailOutboxRepo, { reportCodes: securityCodes, payloadKey: outboxPayloadKeyRing });
  // §10.1: e-mail, recovery-email and second-factor changes freeze during a Path B recovery.
  const recoveryRequestRepo = new PrismaRecoveryRequestRepository(prisma);
  // Phase 8: product events → webhook fan-out; delivery worker (started in main.ts).
  const events = wireEvents({ env, prisma, audit: auditRepo, outboxPayloadKey: outboxPayloadKeyRing });
  const sensitiveChangeGuard = new RecoveryAwareChangeGuard(recoveryRequestRepo, auditRepo);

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
  const socialProviders = new SocialProviderRegistry(
    OAUTH_PROVIDERS.map((name) => legacyProviderFactory(name)),
    (name) => killSwitches.isAvailable(`social:${name}`),
  );
  const oauthProviderFactory = socialProviders.resolve;


  // --- Rate limit config ---
  // §14.3: Idempotency-Key records (HTTP and gRPC mutations).
  const idempotencyStore = new PrismaIdempotencyStore(prisma);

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
    userRepo, passwordHasher, otpHasher, sessionService,
    verificationRepo, emailSender, auditRepo, rateLimiter, auditSubjectMapRepo, breachChecker,
    {
      signupRateMax: rateLimitConfig.signupRateMax,
      signupRateWindowMs: rateLimitConfig.signupRateWindowMs,
      signupEmailRateMax: rateLimitConfig.signupEmailRateMax,
      signupEmailRateWindowMs: rateLimitConfig.signupEmailRateWindowMs,
      signupIpEmailRateMax: rateLimitConfig.signupIpEmailRateMax,
      signupIpEmailRateWindowMs: rateLimitConfig.signupIpEmailRateWindowMs,
    },
    rbacService,
    killSwitches,
  );

  const loginUseCase = new LoginUseCase(
    userRepo, passwordHasher, sessionService, auditRepo, loginTracker, rateLimiter, preAuthTokenStore,
    {
      loginRateMax: rateLimitConfig.loginRateMax,
      loginRateWindowMs: rateLimitConfig.loginRateWindowMs,
      ipAccountRateMax: env.RATE_LIMIT_LOGIN_IP_ACCOUNT_MAX,
      ipAccountRateWindowMs: env.RATE_LIMIT_LOGIN_IP_ACCOUNT_WINDOW_MS,
    },
    rbacService,
    secondFactorInventory,
    killSwitches,
  );

  const logoutUseCase = new LogoutUseCase(sessionService, auditRepo);
  const logoutAllUseCase = new LogoutAllUseCase(sessionService, auditRepo, securityNotifier, async (id) => (await userRepo.findById(id))?.email ?? null);
  const revokeSessionUseCase = new RevokeSessionUseCase(sessionService, auditRepo);
  const listSessionsUseCase = new ListSessionsUseCase(sessionService);

  const sendEmailVerificationUseCase = new SendEmailVerificationUseCase(
    userRepo, verificationRepo, emailSender, auditRepo, rateLimiter, otpHasher,
    { verifyEmailRateMax: rateLimitConfig.verifyEmailRateMax, verifyEmailRateWindowMs: rateLimitConfig.verifyEmailRateWindowMs },
  );

  const confirmEmailVerificationUseCase = new ConfirmEmailVerificationUseCase(
    verificationRepo, auditRepo, otpHasher, cacheStore, sessionService,
  );

  const requestPasswordResetUseCase = new RequestPasswordResetUseCase(
    userRepo, verificationRepo, emailSender, auditRepo, rateLimiter, otpHasher,
    { resetRateMax: rateLimitConfig.resetRateMax, resetRateWindowMs: rateLimitConfig.resetRateWindowMs },
  );

  const confirmPasswordResetUseCase = new ConfirmPasswordResetUseCase(
    userRepo, verificationRepo, sessionService, auditRepo, passwordHasher, otpHasher, cacheStore, breachChecker, securityNotifier,
  );

  const changePasswordUseCase = new ChangePasswordUseCase(
    userRepo, passwordHasher, sessionService, auditRepo, breachChecker, securityNotifier,
  );

  const oauthAuthorizeUseCase = new OAuthAuthorizeUseCase(cacheStore, oauthProviderFactory);

  const oauthCallbackUseCase = new OAuthCallbackUseCase(
    userRepo, oauthAccountRepo, sessionService, auditRepo, cacheStore, oauthProviderFactory,
    preAuthTokenStore, rbacService, secondFactorInventory,
  );

  const sendPhoneVerificationUseCase = new SendPhoneVerificationUseCase(
    userRepo, verificationRepo, smsSender, auditRepo, rateLimiter, otpHasher,
    { verifyPhoneRateMax: rateLimitConfig.verifyPhoneRateMax, verifyPhoneRateWindowMs: rateLimitConfig.verifyPhoneRateWindowMs },
  );

  const confirmPhoneVerificationUseCase = new ConfirmPhoneVerificationUseCase(
    verificationRepo, auditRepo, otpHasher, cacheStore, securityNotifier,
  );

  const getProfileUseCase = new GetProfileUseCase(userRepo, oauthAccountRepo, rbacService);
  const updateProfileUseCase = new UpdateProfileUseCase(userRepo, auditRepo, rbacService, events.publisher, uow);
  const updatePhoneUseCase = new UpdatePhoneUseCase(userRepo, auditRepo);
  const requestEmailChangeUseCase = new RequestEmailChangeUseCase(
    userRepo, passwordHasher, auditRepo, verificationRepo, emailSender, otpHasher, securityNotifier, sensitiveChangeGuard,
  );
  // The revert hook is bound once the lifecycle services exist (below).
  let onEmailChanged: ((user: { id: string }, oldEmail: string, newEmail: string, meta: { ipAddress: string; userAgent: string }) => Promise<void>) | null = null;
  const completeEmailChangeUseCase = new CompleteEmailChangeUseCase(
    userRepo, verificationRepo, auditRepo, otpHasher, cacheStore, sessionService,
    async (user, oldEmail, newEmail, meta) => {
      await auditSubjectMapRepo.upsert(user.id, newEmail, meta.ipAddress);
      await onEmailChanged?.(user, oldEmail, newEmail, meta);
    },
    uow,
  );
  const validateSessionUseCase = new ValidateSessionUseCase(sessionService, accountStateService);
  const validateSessionCookieUseCase = new ValidateSessionCookieUseCase(sessionService, cookieKeyRing);

  const setupTotpUseCase = new SetupTotpUseCase(
    userRepo, mfaFactorRepo, totpService, auditRepo, totpEncryptionKeyRing, sensitiveChangeGuard,
  );
  const activateTotpUseCase = new ActivateTotpUseCase(
    userRepo, mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher, cacheStore, auditRepo, totpEncryptionKeyRing, securityNotifier, sensitiveChangeGuard,
  );
  const disableMfaUseCase = new DisableMfaUseCase(userRepo, mfaFactorRepo, recoveryCodeRepo, auditRepo, secondFactorInventory, securityNotifier, sensitiveChangeGuard);
  const regenerateRecoveryCodesUseCase = new RegenerateRecoveryCodesUseCase(userRepo, recoveryCodeRepo, recoveryCodeHasher, auditRepo, securityNotifier, sensitiveChangeGuard);
  const verifyMfaChallengeUseCase = new VerifyMfaChallengeUseCase(
    userRepo, mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher, preAuthTokenStore,
    cacheStore, sessionService, auditRepo, totpEncryptionKeyRing,
  );
  const stepUpUseCase = new StepUpUseCase(
    userRepo, passwordHasher, mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher,
    cacheStore, sessionService, auditRepo, totpEncryptionKeyRing, secondFactorInventory,
  );

  // --- Phase 2: identity & legal ---
  const recoveryEmailRepo = new PrismaRecoveryEmailRepository(prisma);
  const recoveryEmailService = new RecoveryEmailService(
    userRepo, recoveryEmailRepo, verificationRepo, otpHasher, emailSender,
    securityNotifier, auditRepo, rateLimiter, cacheStore, sensitiveChangeGuard,
  );
  const legalService = new LegalService(new PrismaLegalRepository(prisma), auditRepo);
  const staffAdminRepo = new PrismaStaffAdminRepository(prisma);

  // --- Phase 3: hosted sign-in (interactions) ---
  const passwordAuthenticator = new PasswordAuthenticator(userRepo, passwordHasher, auditRepo, loginTracker, rateLimiter, {
    loginRateMax: rateLimitConfig.loginRateMax,
    loginRateWindowMs: rateLimitConfig.loginRateWindowMs,
    ipAccountRateMax: env.RATE_LIMIT_LOGIN_IP_ACCOUNT_MAX,
    ipAccountRateWindowMs: env.RATE_LIMIT_LOGIN_IP_ACCOUNT_WINDOW_MS,
  });
  const secondFactorVerifier = new SecondFactorVerifier(mfaFactorRepo, recoveryCodeRepo, totpService, recoveryCodeHasher, cacheStore, totpEncryptionKeyRing);
  const interactionService = new InteractionService(
    withBreaker(new RedisInteractionStore(redis), redisExec),
    csrfKeyRing,
    env.INTERACTION_TTL_SECONDS,
  );
  // --- Phase 5: passkeys ---
  const passkeyService = new PasskeyService({
    passkeys: new PrismaPasskeyRepository(prisma),
    challenges: withBreaker(new RedisWebAuthnChallengeStore(redis), redisExec),
    users: userRepo,
    inventory: secondFactorInventory,
    notifier: securityNotifier,
    audit: auditRepo,
    config: { rpId: new URL(env.PUBLIC_ORIGIN).hostname, rpName: env.WEBAUTHN_RP_NAME, origin: env.PUBLIC_ORIGIN },
    guard: sensitiveChangeGuard,
    features: killSwitches,
  });
  const signInFlow = new SignInFlow({
    interactions: interactionService,
    users: userRepo,
    passwordAuth: passwordAuthenticator,
    passwordHasher,
    breachChecker,
    secondFactors: secondFactorVerifier,
    passkeys: passkeyService,
    inventory: secondFactorInventory,
    recoveryCodes: recoveryCodeRepo,
    legal: legalService,
    sessions: sessionService,
    socialProviders,
    oauthAccounts: oauthAccountRepo,
    notifier: securityNotifier,
    audit: auditRepo,
    auditSubjects: auditSubjectMapRepo,
    sendEmailCode: sendEmailVerificationUseCase,
    confirmEmailCode: confirmEmailVerificationUseCase,
    publicOrigin: env.PUBLIC_ORIGIN,
    signupEnabled: () => killSwitches.isAvailable('signup'),
    features: killSwitches,
    bot: botProtection,
  });
  const oidc = wireOidc({
    env, prisma, redis, redisExec,
    users: userRepo,
    audit: auditRepo,
    notifier: securityNotifier,
    sessions: sessionService,
    interactions: interactionService,
    signIn: signInFlow,
    outboxPayloadKey: outboxPayloadKeyRing,
    events: events.publisher,
    allowPrivateOutboundTargets: env.WEBHOOK_ALLOW_PRIVATE_TARGETS,
    features: killSwitches,
    uow,
  });

  // --- Phase 6: account lifecycle ---
  const lifecycle = wireLifecycle({
    env, prisma, redis, uow,
    users: userRepo,
    audit: auditRepo,
    auditSubjects: auditSubjectMapRepo,
    notifier: securityNotifier,
    sessions: sessionService,
    interactions: interactionService,
    signIn: signInFlow,
    passkeys: passkeyService,
    disableTotp: disableMfaUseCase,
    mfaFactors: mfaFactorRepo,
    recoveryCodes: recoveryCodeRepo,
    recoveryEmails: recoveryEmailRepo,
    recoveryRequests: recoveryRequestRepo,
    securityCodes,
    verifications: verificationRepo,
    emailSender,
    otpHasher,
    passwordHasher,
    breachChecker,
    rateLimiter,
    cache: cacheStore,
    grants: oidc.revocation,
    events: events.publisher,
    bot: botProtection,
  });
  onEmailChanged = (user, oldEmail, newEmail, meta) => lifecycle.reports.recordEmailChange(user, oldEmail, newEmail, meta);

  // --- Phase 7: Account API ---
  const accountApiService = new AccountApiService({
    users: userRepo,
    sessions: sessionService,
    clients: oidc.clients,
    grants: oidc.grants,
    revocation: oidc.revocation,
    passkeys: passkeyService,
    inventory: secondFactorInventory,
    recoveryCodes: recoveryCodeRepo,
    recoveryEmails: recoveryEmailRepo,
    activity: new PrismaAccountActivityRepository(prisma),
    device: new UaParserDeviceParser(),
    audit: auditRepo,
  });

  const internalApiKeyRing = resolveKeyRing({
    ringJson: env.INTERNAL_API_KEY_RING,
    currentSecret: env.INTERNAL_API_SECRET,
    previousSecret: env.INTERNAL_API_SECRET_PREVIOUS,
  });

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
    revokeSessionUseCase, listSessionsUseCase,
    sendEmailVerificationUseCase, confirmEmailVerificationUseCase,
    requestPasswordResetUseCase, confirmPasswordResetUseCase, changePasswordUseCase,
    oauthAuthorizeUseCase, oauthCallbackUseCase,
    sendPhoneVerificationUseCase, confirmPhoneVerificationUseCase,
    getProfileUseCase, updateProfileUseCase, updatePhoneUseCase, requestEmailChangeUseCase, completeEmailChangeUseCase, rbacService, accountStateService,
    validateSessionUseCase, validateSessionCookieUseCase, healthCheckUseCase, sessionService, sessionCookies, sessionClassPolicy, cookieKeyRing, csrfKeyRing, rateLimiter, auditRepo, auditSubjectMapRepo, emailOutboxRepo,
    setupTotpUseCase, activateTotpUseCase, disableMfaUseCase, regenerateRecoveryCodesUseCase,
    verifyMfaChallengeUseCase, stepUpUseCase,
    recoveryEmailService, legalService, securityNotifier, socialProviders, secondFactorInventory, staffAdminRepo,
    interactionService, signInFlow, passwordAuthenticator, secondFactorVerifier, passkeyService, internalApiKeyRing,
    userRepo, recoveryCodeRepo,
    oidc,
    lifecycle,
    uow,
    accountApiService,
    recoveryRequestRepo,
    events,
    idempotencyStore,
    killSwitches,
    botProtection,
    adminQueries: new PrismaAdminQueries(prisma),
    auditChainVerifier: new AuditChainVerifier(new PrismaAuditChainReader(prisma), auditRepo, (message, details) => logger.error({ ...details, alert: 'critical' }, message)),
  };
}
