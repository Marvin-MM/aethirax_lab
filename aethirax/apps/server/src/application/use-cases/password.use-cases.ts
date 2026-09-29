/**
 * Password reset use cases.
 * - RequestPasswordResetUseCase: always returns success (prevents enumeration)
 * - ConfirmPasswordResetUseCase: verifies OTP, updates password, revokes all sessions
 * - ChangePasswordUseCase: for logged-in users changing their password
 */
import type {
  IUserRepository,
  IVerificationRepository,
  IEmailSender,
  IAuditLogRepository,
  IRateLimiter,
  IPasswordHasher,
  IOtpHasher,
  ISessionStore,
  ICacheStore,
  IBreachChecker,
} from '../../ports/outbound/index.js';
import { assertPasswordNotBreached } from '../shared/breach-check.js';
import { bestEffort } from '../shared/best-effort.js';
import { Email } from '../../domain/value-objects/email.js';
import { contextWordsFromEmail } from '../../domain/value-objects/password-blocklist.js';
import { Password } from '../../domain/value-objects/password.js';
import { PASSWORD_ONLY_MIN_LENGTH } from '../../contexts/credential/domain/password-policy.js';
import { generateOtp, getOtpExpiresAt } from '../../shared/crypto/otp-generator.js';
import { AuditEventType } from '../../shared/types/index.js';
import { OtpError, NotFoundError, AuthError } from '../../shared/errors/index.js';
import { OTP_EXPIRY_MINUTES, OTP_MAX_ATTEMPTS, OTP_ATTEMPT_KEY_PREFIX } from '../../shared/constants.js';
import { Session } from '../../domain/entities/session.js';

// ---------------------------------------------------------------------------
// Request Password Reset
// ---------------------------------------------------------------------------
export class RequestPasswordResetUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly verificationRepo: IVerificationRepository,
    private readonly emailSender: IEmailSender,
    private readonly auditRepo: IAuditLogRepository,
    private readonly rateLimiter: IRateLimiter,
    private readonly otpHasher: IOtpHasher,
    private readonly config: {
      resetRateMax: number;
      resetRateWindowMs: number;
    },
  ) {}

  async execute(params: {
    email: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    // Rate limit by IP — max 3 per 15 minutes
    const ipRateResult = await this.rateLimiter.check(
      `password-reset-ip:${params.ipAddress}`,
      this.config.resetRateMax,
      this.config.resetRateWindowMs,
    );
    if (!ipRateResult.allowed) {
      // Still return void — don't reveal rate limit info to unauthenticated caller
      return;
    }

    // Always validate email format before doing anything else
    let normalizedEmail: string;
    try {
      normalizedEmail = Email.create(params.email).value;
    } catch {
      // Return success regardless — don't reveal that email is invalid
      return;
    }

    // Rate limit by email (3 per hour)
    const emailRateResult = await this.rateLimiter.check(
      `password-reset-email:${normalizedEmail}`,
      3,
      3600000,
    );
    if (!emailRateResult.allowed) {
      return; // Silent — don't reveal
    }

    // If user exists, send OTP — ALWAYS return void regardless. Detached on
    // purpose (response timing must not depend on whether a user exists or
    // an email got sent), so its rejection must be contained here rather
    // than becoming an unhandled rejection that kills the process.
    bestEffort(this.sendResetOtpIfExists(normalizedEmail, params.ipAddress, params.userAgent));
  }

  private async sendResetOtpIfExists(
    email: string,
    ipAddress: string,
    userAgent: string,
  ): Promise<void> {
    const user = await this.userRepo.findByEmail(email);
    if (!user) return;

    const otp = generateOtp();
    const otpHash = await this.otpHasher.hash(otp);

    await this.verificationRepo.createEmailVerification({
      id: crypto.randomUUID(),
      userId: user.id,
      type: 'password_reset',
      otpHash,
      otpSecretKid: this.otpHasher.currentKid?.() ?? 'v1',
      expiresAt: getOtpExpiresAt(OTP_EXPIRY_MINUTES),
      ipAddress,
    });

    await this.emailSender.sendPasswordResetOtp(email, otp, ipAddress);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: user.id,
      eventType: AuditEventType.PASSWORD_RESET_REQUESTED,
      ipAddress,
      userAgent,
    });
  }
}

// ---------------------------------------------------------------------------
// Confirm Password Reset
// ---------------------------------------------------------------------------
export class ConfirmPasswordResetUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly verificationRepo: IVerificationRepository,
    private readonly sessionStore: ISessionStore,
    private readonly auditRepo: IAuditLogRepository,
    private readonly passwordHasher: IPasswordHasher,
    private readonly otpHasher: IOtpHasher,
    private readonly cacheStore: ICacheStore,
    private readonly breachChecker: IBreachChecker,
  ) {}

  async execute(params: {
    email: string;
    otp: string;
    newPassword: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const email = Email.create(params.email);
    // Deliberately validated with the strict (no-MFA) minimum even for
    // MFA-enabled accounts: this flow is unauthenticated, and making the
    // policy depend on the target account's MFA state would leak account
    // state through which validation error is returned.
    const newPassword = Password.create(params.newPassword);

    const user = await this.userRepo.findByEmail(email.value);

    // Breach-check BEFORE branching on account existence, and for unknown
    // accounts too. If it only ran for existing users, its distinct error
    // codes (PASSWORD_BREACHED / PASSWORD_CHECK_TEMPORARILY_UNAVAILABLE)
    // would fire before any OTP validation and let an unauthenticated
    // caller probe whether an email has an account. This way the error
    // surface up to OTP verification is identical either way.
    await assertPasswordNotBreached({
      breachChecker: this.breachChecker,
      auditRepo: this.auditRepo,
      password: newPassword.rawValue,
      userId: user?.id ?? null,
      // Derived from the SUBMITTED e-mail, never the account record, so the
      // result cannot reveal whether the account exists.
      contextWords: contextWordsFromEmail(email.value),
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });

    if (!user) {
      // Timing attack mitigation — run a dummy hash to keep timing consistent
      await this.passwordHasher.hash(params.newPassword);
      throw new OtpError('Invalid or expired reset code.', 'OTP_INVALID');
    }

    const result = await this.verificationRepo.verifyEmailOtpTransaction({
      userId: user.id,
      type: 'password_reset',
      verifyFn: async (otpHash: string, otpSecretKid: string) => {
        const attemptKey = `${OTP_ATTEMPT_KEY_PREFIX}:reset:${user.id}`;
        const attempts = await this.cacheStore.incr(attemptKey, OTP_EXPIRY_MINUTES * 60);
        // Unauthenticated flow: deliberately returns the same generic
        // "invalid" result as a wrong code — a distinct max-attempts error
        // here would only exist for accounts that do exist (enumeration).
        if (attempts > OTP_MAX_ATTEMPTS) return false;
        return this.otpHasher.verify(otpHash, params.otp, otpSecretKid);
      },
      onSuccess: async (_tx) => {
        const newHash = await this.passwordHasher.hash(newPassword.rawValue);
        await this.userRepo.update(user.id, {
          passwordHash: newHash,
          // Reset always enforces the strict 15-character minimum.
          passwordRequiresSecondFactor: false,
          passwordChangedAt: new Date(),
          credentialResetRequired: false,
          passwordUpgradeRequired: false,
          passwordUpgradeRequiredAt: null,
          passwordUpgradeGraceExpiresAt: null,
        });
        await this.cacheStore.del(`${OTP_ATTEMPT_KEY_PREFIX}:reset:${user.id}`);
      },
    });

    if (!result.success) {
      throw new OtpError(
        result.reason === 'expired'
          ? 'Reset code has expired. Please request a new one.'
          : 'Invalid or expired reset code.',
        result.reason === 'expired' ? 'OTP_EXPIRED' : 'OTP_INVALID',
      );
    }

    // Revoke all sessions after password reset (security best practice),
    // plus a session_version bump (Priority 5) so the revocation isn't
    // limited to whatever this service's sorted-set index currently knows about.
    const newVersion = await this.sessionStore.incrementUserSessionVersion(user.id);
    await Promise.all([
      this.sessionStore.revokeAll(user.id),
      this.userRepo.update(user.id, { sessionVersion: newVersion }),
    ]);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: user.id,
      eventType: AuditEventType.PASSWORD_RESET_COMPLETED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
  }
}

// ---------------------------------------------------------------------------
// Change Password (authenticated)
// ---------------------------------------------------------------------------
export class ChangePasswordUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly passwordHasher: IPasswordHasher,
    private readonly sessionStore: ISessionStore,
    private readonly auditRepo: IAuditLogRepository,
    private readonly breachChecker: IBreachChecker,
    private readonly config: { sessionTtlDays: number },
  ) {}

  async execute(params: {
    userId: string;
    currentSessionId: string;
    currentPassword: string;
    newPassword: string;
    ipAddress: string;
    userAgent: string;
    revokeAllSessions: boolean;
  }): Promise<{ sessionId: string; sessionExpiresAt: Date; ttlSeconds: number }> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    if (!user.passwordHash) {
      throw new AuthError(
        'Cannot set password for an OAuth-only account via this endpoint. Use the profile settings.',
        'FORBIDDEN',
        403,
      );
    }

    const valid = await this.passwordHasher.verify(user.passwordHash, Password.fromRaw(params.currentPassword).rawValue);
    if (!valid) {
      throw new AuthError('Current password is incorrect.', 'INVALID_CREDENTIALS', 401);
    }

    // Authenticated flow — safe to apply the NIST SP 800-63B-4 MFA-aware
    // minimum (8 with MFA enabled, 15 without); no account-state oracle here.
    const newPassword = Password.create(params.newPassword, user.mfaEnabled);

    await assertPasswordNotBreached({
      breachChecker: this.breachChecker,
      auditRepo: this.auditRepo,
      password: newPassword.rawValue,
      userId: user.id,
      contextWords: [...contextWordsFromEmail(user.email), user.firstName, user.lastName],
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });

    const newHash = await this.passwordHasher.hash(newPassword.rawValue);
    await this.userRepo.update(params.userId, {
      passwordHash: newHash,
      passwordRequiresSecondFactor: [...newPassword.rawValue].length < PASSWORD_ONLY_MIN_LENGTH,
      passwordChangedAt: new Date(),
      passwordUpgradeRequired: false,
      passwordUpgradeRequiredAt: null,
      passwordUpgradeGraceExpiresAt: null,
    });

    // Sensitive account change (Priority 5): bump session_version so every
    // old session is invalid immediately, then mint one fresh current
    // session stamped with the new version.
    const newVersion = await this.sessionStore.incrementUserSessionVersion(params.userId);
    await this.userRepo.update(params.userId, { sessionVersion: newVersion });
    if (params.revokeAllSessions) await this.sessionStore.revokeAll(params.userId);

    const ttlSeconds = this.config.sessionTtlDays * 24 * 60 * 60;
    const newSession = Session.create({
      userId: user.id,
      email: user.email,
      emailVerified: user.emailVerified,
      userAgent: params.userAgent,
      ipAddress: params.ipAddress,
      ttlSeconds,
      sessionVersion: newVersion,
      aal: user.mfaEnabled ? 2 : 1,
    });
    await this.sessionStore.create(newSession, ttlSeconds);
    await this.sessionStore.addToUserSessionSet(user.id, newSession.sessionId, ttlSeconds);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.PASSWORD_CHANGED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.SESSION_VERSION_INCREMENTED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { newVersion, reason: 'password_changed' },
    });

    return { sessionId: newSession.sessionId, sessionExpiresAt: newSession.expiresAt, ttlSeconds };
  }

  async setInitialPassword(params: {
    userId: string;
    newPassword: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<{ sessionId: string; sessionExpiresAt: Date; ttlSeconds: number }> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    if (user.passwordHash) throw new AuthError('A local password is already configured.', 'CONFLICT', 409);

    const password = Password.create(params.newPassword, user.mfaEnabled);
    await assertPasswordNotBreached({
      breachChecker: this.breachChecker,
      auditRepo: this.auditRepo,
      password: password.rawValue,
      userId: user.id,
      contextWords: [...contextWordsFromEmail(user.email), user.firstName, user.lastName],
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    const newHash = await this.passwordHasher.hash(password.rawValue);
    const newVersion = await this.sessionStore.incrementUserSessionVersion(user.id);
    await this.userRepo.update(user.id, {
      passwordHash: newHash,
      passwordRequiresSecondFactor: [...password.rawValue].length < PASSWORD_ONLY_MIN_LENGTH,
      passwordChangedAt: new Date(),
      sessionVersion: newVersion,
      passwordUpgradeRequired: false,
      passwordUpgradeRequiredAt: null,
      passwordUpgradeGraceExpiresAt: null,
    });
    await this.sessionStore.revokeAll(user.id);
    const ttlSeconds = this.config.sessionTtlDays * 24 * 60 * 60;
    const session = Session.create({
      userId: user.id, email: user.email, emailVerified: user.emailVerified,
      userAgent: params.userAgent, ipAddress: params.ipAddress, ttlSeconds,
      sessionVersion: newVersion, aal: user.mfaEnabled ? 2 : 1, lastStepUpAt: new Date(),
    });
    await this.sessionStore.create(session, ttlSeconds);
    await this.sessionStore.addToUserSessionSet(user.id, session.sessionId, ttlSeconds);
    void this.auditRepo.create({
      id: crypto.randomUUID(), userId: user.id, eventType: AuditEventType.PASSWORD_CHANGED,
      ipAddress: params.ipAddress, userAgent: params.userAgent, metadata: { initialPassword: true },
    });
    return { sessionId: session.sessionId, sessionExpiresAt: session.expiresAt, ttlSeconds };
  }
}
