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
import { Password } from '../../domain/value-objects/password.js';
import type { SessionService } from '../../contexts/session/application/session.service.js';
import { toRotatedSession, type RotatedSession } from '../../contexts/session/application/rotated-session.js';
import type { AccountStateService } from '../services/account-state.service.js';
import { NotFoundError, ConflictError, AuthError, OtpError } from '../../shared/errors/index.js';
import { AuditEventType, type UserProfile, type OAuthProvider } from '../../shared/types/index.js';
import { toPublicUser } from '../mappers/public-user.mapper.js';
import type { RbacService } from '../services/rbac.service.js';
import { generateOtp, getOtpExpiresAt } from '../../shared/crypto/otp-generator.js';
import { OTP_EXPIRY_MINUTES, OTP_MAX_ATTEMPTS, OTP_ATTEMPT_KEY_PREFIX } from '../../shared/constants.js';
import { assertPasswordUpgradeNotBlocking } from '../shared/password-upgrade.js';
import type { ISecurityNotifier } from '../../contexts/notification/ports/security-notifier.port.js';
import { immediateUnitOfWork, type IUnitOfWork } from '../../contexts/platform/ports/unit-of-work.port.js';
import type { ISensitiveChangeGuard } from '../../contexts/identity/ports/sensitive-change-guard.port.js';
import { maskEmail } from '../../contexts/notification/domain/security-notification.js';
import type { IProductEventPublisher } from '../../contexts/events/ports/product-events.port.js';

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
    private readonly events?: IProductEventPublisher,
    private readonly uow: IUnitOfWork = immediateUnitOfWork,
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

    // The update and its `user.updated` event commit together (§12.1).
    const updated = await this.uow.run(async () => {
      const row = await this.userRepo.update(params.userId, updates);
      void this.auditRepo.create({
        id: crypto.randomUUID(),
        userId: params.userId,
        eventType: AuditEventType.PROFILE_UPDATED,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
        metadata: { fields: Object.keys(updates) },
      });
      if (Object.keys(updates).length > 0) {
        await this.events?.publish({ type: 'user.updated', userId: params.userId, occurredAt: new Date(), data: { fields: Object.keys(updates) } });
      }
      return row;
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
    private readonly notifier?: ISecurityNotifier,
    private readonly guard?: ISensitiveChangeGuard,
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
    await this.guard?.assertAllowed(user.id, 'email');

    if (!user.passwordHash) {
      throw new AuthError(
        'OAuth-only accounts cannot change email without first setting a password.',
        'FORBIDDEN',
        403,
      );
    }

    const validPassword = await this.passwordHasher.verify(user.passwordHash, Password.fromRaw(params.password).rawValue);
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
    const eventId = crypto.randomUUID();
    await this.notifier?.notify({
      type: 'email_change_requested',
      userId: user.id,
      recipients: [user.email],
      occurredAt: new Date(),
      eventId,
      details: { ipAddress: params.ipAddress, maskedAddress: maskEmail(newEmail.value) },
    });

    void this.auditRepo.create({
      id: eventId,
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
    private readonly cacheStore: ICacheStore,
    private readonly sessions: SessionService,
    private readonly onEmailChanged?: (user: { id: string }, oldEmail: string, newEmail: string, meta: { ipAddress: string; userAgent: string }) => Promise<void>,
    private readonly uow: IUnitOfWork = immediateUnitOfWork,
  ) {}

  async execute(params: {
    userId: string;
    /** Public handle of the caller's session (rotated). */
    currentSessionHandle: string;
    otp: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<RotatedSession> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    if (!user.pendingEmail) {
      throw new OtpError('No email change is currently pending.', 'OTP_INVALID');
    }

    const pendingEmail = user.pendingEmail;

    // Consuming the code, swapping the address and everything that records
    // the change (revert window, notices, `user.email_changed`) commit as one
    // unit of work (§12.1). The session rotation (Redis) follows the commit.
    const result = await this.uow.run(async () => {
      const verified = await this.verifyAndSwap(params, pendingEmail);
      if (verified.success) {
        void this.auditRepo.create({
          id: crypto.randomUUID(),
          userId: params.userId,
          eventType: AuditEventType.EMAIL_CHANGE_COMPLETED,
          ipAddress: params.ipAddress,
          userAgent: params.userAgent,
        });
        // §10.3: the OLD address gets a 7-day revert code; the audit subject map follows.
        await this.onEmailChanged?.(user, user.email, pendingEmail, { ipAddress: params.ipAddress, userAgent: params.userAgent });
      }
      return verified;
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
    const rotated = await this.sessions.rotateAfterSensitiveChange({
      user: { id: params.userId, email: pendingEmail, emailVerified: true },
      currentHandle: params.currentSessionHandle,
      reverifiedEvents: [],
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      reason: 'credential_change',
    });

    return toRotatedSession(rotated.secret, rotated.session);
  }

  private verifyAndSwap(params: { userId: string; otp: string }, pendingEmail: string): Promise<{ success: boolean; reason?: string }> {
    return this.verificationRepo.verifyEmailOtpTransaction({
      userId: params.userId,
      type: 'email_change',
      verifyFn: async (otpHash: string, otpSecretKid: string) => {
        const attemptKey = `${OTP_ATTEMPT_KEY_PREFIX}:email_change:${params.userId}`;
        const attempts = await this.cacheStore.incr(attemptKey, OTP_EXPIRY_MINUTES * 60);
        // Authenticated flow — accurate max-attempts error is safe here
        // (userId comes from the caller's own session).
        if (attempts > OTP_MAX_ATTEMPTS) {
          throw new OtpError('Maximum verification attempts exceeded. Please request a new code.', 'OTP_MAX_ATTEMPTS');
        }
        return this.otpHasher.verify(otpHash, params.otp, otpSecretKid);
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
  }
}

// ---------------------------------------------------------------------------
// Validate Session (DEPRECATED legacy gRPC ValidateSession)
// ---------------------------------------------------------------------------

export interface ValidateSessionResult {
  valid: boolean;
  userId?: string;
  email?: string;
  emailVerified?: boolean;
  errorCode?: string;
}

/**
 * `session_id` is the raw session secret (what legacy callers extracted from
 * the signed cookie). Same validation as every other path (SessionService),
 * plus the cached account state (Postgres stays off the hot path).
 */
export class ValidateSessionUseCase {
  constructor(
    private readonly sessions: SessionService,
    private readonly accountState: AccountStateService,
  ) {}

  async execute(params: {
    sessionId: string;
    ipAddress?: string;
    userAgent?: string;
  }): Promise<ValidateSessionResult> {
    const result = await this.sessions.validate(params.sessionId);
    if (!result.valid) return { valid: false, errorCode: result.reason };

    const account = await this.accountState.get(result.session.userId);
    if (!account?.isActive) return { valid: false, errorCode: 'SESSION_INVALID' };

    return {
      valid: true,
      userId: result.session.userId,
      email: result.session.email,
      emailVerified: result.session.emailVerified,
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
