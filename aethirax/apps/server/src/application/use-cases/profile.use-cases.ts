/**
 * Profile management use cases.
 */
import type {
  IUserRepository,
  IOAuthAccountRepository,
  IAuditLogRepository,
  IPasswordHasher,
  IVerificationRepository,
  IEmailSender,
  IOtpHasher,
  ICacheStore,
} from '../../ports/outbound/index.js';
import { Email } from '../../domain/value-objects/email.js';
import { Username } from '../../domain/value-objects/username.js';
import { PhoneNumber } from '../../domain/value-objects/phone-number.js';
import { NotFoundError, ConflictError, AuthError, OtpError } from '../../shared/errors/index.js';
import { AuditEventType, type UserProfile, type OAuthProvider } from '../../shared/types/index.js';
import { toPublicUser } from '../mappers/public-user.mapper.js';
import type { RbacService } from '../services/rbac.service.js';
import { generateOtp, getOtpExpiresAt } from '../../shared/crypto/otp-generator.js';
import { OTP_EXPIRY_MINUTES, OTP_MAX_ATTEMPTS, OTP_ATTEMPT_KEY_PREFIX } from '../../shared/constants.js';
import { Session } from '../../domain/entities/session.js';
import { assertPasswordUpgradeNotBlocking } from '../shared/password-upgrade.js';

// ---------------------------------------------------------------------------
// Get Profile
// ---------------------------------------------------------------------------
export class GetProfileUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly oauthAccountRepo: IOAuthAccountRepository,
    private readonly rbac: RbacService,
  ) {}

  async execute(userId: string): Promise<UserProfile> {
    const user = await this.userRepo.findById(userId);
    if (!user) throw new NotFoundError('User');

    const oauthAccounts = await this.oauthAccountRepo.findByUserId(userId);
    const oauthProviders = oauthAccounts.map((a) => a.provider as OAuthProvider);
    const { roleName, permissions } = await this.rbac.resolve(user.roleId);

    return toPublicUser(user, oauthProviders, roleName, permissions);
  }
}

// ---------------------------------------------------------------------------
// Update Profile
// ---------------------------------------------------------------------------
export class UpdateProfileUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly auditRepo: IAuditLogRepository,
    private readonly rbac: RbacService,
  ) {}

  async execute(params: {
    userId: string;
    firstName?: string;
    lastName?: string;
    username?: string;
    avatarUrl?: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<UserProfile> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');

    const updates: Parameters<typeof this.userRepo.update>[1] = {};

    if (params.firstName !== undefined) {
      updates.firstName = params.firstName.trim();
    }
    if (params.lastName !== undefined) {
      updates.lastName = params.lastName.trim();
    }
    if (params.avatarUrl !== undefined) {
      updates.avatarUrl = params.avatarUrl;
    }
    if (params.username !== undefined) {
      const username = Username.create(params.username);

      // Check uniqueness — catch the unique constraint violation below
      const existing = await this.userRepo.findByUsername(username.value);
      if (existing && existing.id !== params.userId) {
        throw new ConflictError('This username is already taken', 'USERNAME_TAKEN');
      }
      updates.username = username.value;
    }

    const updated = await this.userRepo.update(params.userId, updates);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.PROFILE_UPDATED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { fields: Object.keys(updates) },
    });

    const { roleName, permissions } = await this.rbac.resolve(updated.roleId);
    return toPublicUser(updated, [], roleName, permissions);
  }
}

// ---------------------------------------------------------------------------
// Update Phone
// ---------------------------------------------------------------------------
export class UpdatePhoneUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly auditRepo: IAuditLogRepository,
  ) {}

  async execute(params: {
    userId: string;
    phoneNumber: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const phone = PhoneNumber.create(params.phoneNumber);

    const exists = await this.userRepo.existsByPhone(phone.value);
    if (exists) {
      throw new ConflictError('This phone number is already associated with another account', 'PHONE_ALREADY_IN_USE');
    }

    await this.userRepo.update(params.userId, {
      phoneNumber: phone.value,
      phoneVerified: false, // Must re-verify new number
    });

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.PHONE_UPDATED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
  }
}

// ---------------------------------------------------------------------------
// Request Email Change (Priority 10)
// Stores the new address in pending_email and sends it a verification OTP.
// The active `email` column is NEVER touched here — only on confirmation.
// ---------------------------------------------------------------------------
export class RequestEmailChangeUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly passwordHasher: IPasswordHasher,
    private readonly auditRepo: IAuditLogRepository,
    private readonly verificationRepo: IVerificationRepository,
    private readonly emailSender: IEmailSender,
    private readonly otpHasher: IOtpHasher,
  ) {}

  async execute(params: {
    userId: string;
    newEmail: string;
    password: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    assertPasswordUpgradeNotBlocking(user);

    if (!user.passwordHash) {
      throw new AuthError(
        'OAuth-only accounts cannot change email without first setting a password.',
        'FORBIDDEN',
        403,
      );
    }

    const validPassword = await this.passwordHasher.verify(user.passwordHash, params.password);
    if (!validPassword) {
      throw new AuthError('Password is incorrect.', 'INVALID_CREDENTIALS', 401);
    }

    const newEmail = Email.create(params.newEmail);

    // Reject if the new address is already a verified primary email elsewhere.
    const exists = await this.userRepo.existsByEmail(newEmail.value);
    if (exists) {
      throw new ConflictError('This email address is already in use', 'EMAIL_ALREADY_IN_USE');
    }

    // pending_email only — `email`/`emailVerified` stay untouched until confirmed.
    await this.userRepo.update(params.userId, { pendingEmail: newEmail.value });

    const otp = generateOtp();
    const otpHash = await this.otpHasher.hash(otp);
    await this.verificationRepo.createEmailVerification({
      id: crypto.randomUUID(),
      userId: params.userId,
      type: 'email_change',
      otpHash,
      otpSecretKid: this.otpHasher.currentKid?.() ?? 'v1',
      expiresAt: getOtpExpiresAt(OTP_EXPIRY_MINUTES),
      ipAddress: params.ipAddress,
    });

    // OTP goes to the NEW address (proves ownership); the OLD address is
    // notified so the real owner can react if they didn't request this.
    await this.emailSender.sendVerificationOtp(newEmail.value, otp, params.ipAddress);
    await this.emailSender.send({
      to: user.email,
      subject: 'Email change requested on your account',
      html: `<p>A request was made to change the email on your account to ${newEmail.value}. If this wasn't you, please secure your account immediately.</p>`,
      text: `A request was made to change the email on your account to ${newEmail.value}. If this wasn't you, please secure your account immediately.`,
    });

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.EMAIL_CHANGE_REQUESTED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { newEmail: newEmail.value },
    });
  }
}

// ---------------------------------------------------------------------------
// Complete Email Change (Priority 10)
// Verifies the OTP sent to pending_email, promotes it to the active email,
// and revokes all other sessions (the active email is part of session
// identity — see Session.email).
// ---------------------------------------------------------------------------
export class CompleteEmailChangeUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly verificationRepo: IVerificationRepository,
    private readonly auditRepo: IAuditLogRepository,
    private readonly otpHasher: IOtpHasher,
    private readonly legacyOtpHasher: IOtpHasher,
    private readonly cacheStore: ICacheStore,
    private readonly sessionStore: ISessionStore,
    private readonly config: { sessionTtlDays: number },
  ) {}

  async execute(params: {
    userId: string;
    otp: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<{ sessionId: string; sessionExpiresAt: Date; ttlSeconds: number }> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    if (!user.pendingEmail) {
      throw new OtpError('No email change is currently pending.', 'OTP_INVALID');
    }

    const pendingEmail = user.pendingEmail;

    const result = await this.verificationRepo.verifyEmailOtpTransaction({
      userId: params.userId,
      type: 'email_change',
      verifyFn: async (otpHash: string, algorithm: 'hmac_sha256' | 'argon2id', otpSecretKid: string) => {
        const attemptKey = `${OTP_ATTEMPT_KEY_PREFIX}:email_change:${params.userId}`;
        const attempts = await this.cacheStore.incr(attemptKey, OTP_EXPIRY_MINUTES * 60);
        // Authenticated flow — accurate max-attempts error is safe here
        // (userId comes from the caller's own session).
        if (attempts > OTP_MAX_ATTEMPTS) {
          throw new OtpError('Maximum verification attempts exceeded. Please request a new code.', 'OTP_MAX_ATTEMPTS');
        }
        const hasher = algorithm === 'argon2id' ? this.legacyOtpHasher : this.otpHasher;
        return hasher.verify(otpHash, params.otp, otpSecretKid);
      },
      onSuccess: async (_tx) => {
        await this.userRepo.update(params.userId, {
          email: pendingEmail,
          emailVerified: true,
          pendingEmail: null,
        });
        await this.cacheStore.del(`${OTP_ATTEMPT_KEY_PREFIX}:email_change:${params.userId}`);
      },
    });

    if (!result.success) {
      throw new OtpError(
        result.reason === 'expired'
          ? 'Verification code has expired. Please request a new one.'
          : 'Invalid verification code.',
        result.reason === 'expired' ? 'OTP_EXPIRED' : 'OTP_INVALID',
      );
    }

    // The active email is part of session identity — revoke all other
    // sessions so they don't keep presenting the stale email, and bump
    // session_version for the same Priority 5 defense-in-depth reason
    // used after password changes.
    const newVersion = await this.sessionStore.incrementUserSessionVersion(params.userId);
    await Promise.all([
      this.sessionStore.revokeAll(params.userId),
      this.userRepo.update(params.userId, { sessionVersion: newVersion }),
    ]);

    const ttlSeconds = this.config.sessionTtlDays * 24 * 60 * 60;
    const newSession = Session.create({
      userId: params.userId,
      email: pendingEmail,
      emailVerified: true,
      userAgent: params.userAgent,
      ipAddress: params.ipAddress,
      ttlSeconds,
      sessionVersion: newVersion,
      aal: user.mfaEnabled ? 2 : 1,
    });
    await this.sessionStore.create(newSession, ttlSeconds);
    await this.sessionStore.addToUserSessionSet(params.userId, newSession.sessionId, ttlSeconds);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.EMAIL_CHANGE_COMPLETED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });

    return { sessionId: newSession.sessionId, sessionExpiresAt: newSession.expiresAt, ttlSeconds };
  }
}

// ---------------------------------------------------------------------------
// Validate Session (for gRPC use)
// ---------------------------------------------------------------------------
import type { ISessionStore } from '../../ports/outbound/index.js';

export interface ValidateSessionResult {
  valid: boolean;
  userId?: string;
  email?: string;
  emailVerified?: boolean;
  errorCode?: string;
}

export class ValidateSessionUseCase {
  constructor(
    private readonly sessionStore: ISessionStore,
    private readonly userRepo: IUserRepository,
  ) {}

  async execute(params: {
    sessionId: string;
    ipAddress?: string;
    userAgent?: string;
  }): Promise<ValidateSessionResult> {
    const session = await this.sessionStore.findById(params.sessionId);

    if (!session) {
      return { valid: false, errorCode: 'SESSION_NOT_FOUND' };
    }

    // Both lifetimes — sliding idle timeout AND the absolute cap. Checking
    // only expiresAt here previously let this gRPC path accept sessions the
    // HTTP path (ValidateSessionCookieUseCase) had already aged out.
    if (session.isExpired()) {
      return { valid: false, errorCode: 'SESSION_EXPIRED' };
    }

    // Version-based revoke-all (Priority 5) must hold on every validation
    // path: a session missed by revokeAll's index (the exact case the
    // version bump exists for) must not stay valid just because the caller
    // came in over gRPC instead of HTTP.
    const currentVersion = await this.sessionStore.getUserSessionVersion(session.userId);
    if (currentVersion !== null && session.isRevokedByVersion(currentVersion)) {
      return { valid: false, errorCode: 'SESSION_INVALID' };
    }

    // Fetch user to check isActive status
    const user = await this.userRepo.findById(session.userId);
    if (!user || !user.isActive) {
      return { valid: false, errorCode: 'SESSION_INVALID' };
    }

    return {
      valid: true,
      userId: session.userId,
      email: session.email,
      emailVerified: user.emailVerified,
    };
  }
}

// ---------------------------------------------------------------------------
// Health Check
// ---------------------------------------------------------------------------
export interface HealthStatus {
  healthy: boolean;
  redisOk: boolean;
  dbOk: boolean;
  /** True when the Redis circuit breaker is open. Informational only —
   * does NOT make the service healthy. There is no fallback auth path. */
  degradedMode: boolean;
  circuitBreakerStates: Record<string, string>;
}

export class HealthCheckUseCase {
  constructor(
    private readonly checkRedis: () => Promise<boolean>,
    private readonly checkDb: () => Promise<boolean>,
    private readonly getCircuitBreakerStates: () => Record<string, string>,
    private readonly isRedisUnavailable: () => boolean,
  ) {}

  async execute(): Promise<HealthStatus> {
    const [redisOk, dbOk] = await Promise.allSettled([
      this.checkRedis(),
      this.checkDb(),
    ]).then((results) =>
      results.map((r) => (r.status === 'fulfilled' ? r.value : false)),
    );

    // Redis is a hard dependency for session validation — no fallback exists,
    // so the service is only ready when both Redis and the DB are reachable.
    return {
      healthy: redisOk === true && dbOk === true,
      redisOk: redisOk === true,
      dbOk: dbOk === true,
      degradedMode: this.isRedisUnavailable(),
      circuitBreakerStates: this.getCircuitBreakerStates(),
    };
  }
}
