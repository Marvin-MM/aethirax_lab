/**
 * Email verification use cases.
 * - SendEmailVerificationUseCase: generates and sends OTP
 * - ConfirmEmailVerificationUseCase: verifies OTP in an ACID transaction
 */
import type {
  IVerificationRepository,
  IEmailSender,
  IUserRepository,
  IAuditLogRepository,
  IRateLimiter,
  IOtpHasher,
  ICacheStore,
  ISessionStore,
} from '../../ports/outbound/index.js';
import { generateOtp, getOtpExpiresAt } from '../../shared/crypto/otp-generator.js';
import { AuditEventType } from '../../shared/types/index.js';
import { RateLimitError, OtpError } from '../../shared/errors/index.js';
import {
  OTP_EXPIRY_MINUTES,
  OTP_MAX_ATTEMPTS,
  OTP_ATTEMPT_KEY_PREFIX,
} from '../../shared/constants.js';

// ---------------------------------------------------------------------------
// Send Email Verification OTP
// ---------------------------------------------------------------------------
export class SendEmailVerificationUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly verificationRepo: IVerificationRepository,
    private readonly emailSender: IEmailSender,
    private readonly auditRepo: IAuditLogRepository,
    private readonly rateLimiter: IRateLimiter,
    private readonly otpHasher: IOtpHasher,
    private readonly config: {
      verifyEmailRateMax: number;
      verifyEmailRateWindowMs: number;
    },
  ) {}

  async execute(params: {
    userId: string;
    email: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    // Rate limit: max 3 sends per hour per user
    const rateResult = await this.rateLimiter.check(
      `verify-email:${params.userId}`,
      this.config.verifyEmailRateMax,
      this.config.verifyEmailRateWindowMs,
    );
    if (!rateResult.allowed) {
      throw new RateLimitError('Too many verification email requests. Please try again in an hour.');
    }

    const otp = generateOtp();
    const otpHash = await this.otpHasher.hash(otp);

    await this.verificationRepo.createEmailVerification({
      id: crypto.randomUUID(),
      userId: params.userId,
      type: 'email_verification',
      otpHash,
      otpSecretKid: this.otpHasher.currentKid?.() ?? 'v1',
      expiresAt: getOtpExpiresAt(OTP_EXPIRY_MINUTES),
      ipAddress: params.ipAddress,
    });

    await this.emailSender.sendVerificationOtp(params.email, otp, params.ipAddress);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.EMAIL_VERIFICATION_SENT,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
  }
}

// ---------------------------------------------------------------------------
// Confirm Email Verification OTP
// ---------------------------------------------------------------------------
export class ConfirmEmailVerificationUseCase {
  constructor(
    private readonly verificationRepo: IVerificationRepository,
    private readonly auditRepo: IAuditLogRepository,
    private readonly otpHasher: IOtpHasher,
    private readonly cacheStore: ICacheStore,
    /** LEGACY (Priority 7): verifies only in-flight rows hashed before the HMAC migration. */
    private readonly legacyOtpHasher: IOtpHasher,
    private readonly sessionStore: ISessionStore,
  ) {}

  async execute(params: {
    userId: string;
    otp: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const result = await this.verificationRepo.verifyEmailOtpTransaction({
      userId: params.userId,
      type: 'email_verification',
      verifyFn: async (otpHash: string, algorithm: 'hmac_sha256' | 'argon2id', otpSecretKid: string) => {
        // Attempt cap lives in Redis, keyed by user+type — NOT reset by
        // requesting a new OTP (Priority 7), so the cap can't be bypassed
        // by regenerating. Checked before the (cheap HMAC or, for legacy
        // rows, expensive Argon2) verify.
        const attemptKey = `${OTP_ATTEMPT_KEY_PREFIX}:email:${params.userId}`;
        const attempts = await this.cacheStore.incr(attemptKey, OTP_EXPIRY_MINUTES * 60);

        if (attempts > OTP_MAX_ATTEMPTS) {
          // Authenticated flow — safe to tell the caller the cap was hit
          // (no account-existence oracle; the userId comes from their own
          // session). Thrown, not returned, so it isn't conflated with a
          // plain wrong-code 'invalid' result.
          throw new OtpError('Maximum verification attempts exceeded. Please request a new code.', 'OTP_MAX_ATTEMPTS');
        }

        const hasher = algorithm === 'argon2id' ? this.legacyOtpHasher : this.otpHasher;
        return hasher.verify(otpHash, params.otp, otpSecretKid);
      },
      onSuccess: async (_tx) => {
        // Clear attempt counter on success
        await this.cacheStore.del(`${OTP_ATTEMPT_KEY_PREFIX}:email:${params.userId}`);
      },
    });

    if (!result.success) {
      if (result.reason === 'max_attempts') {
        throw new OtpError('Maximum verification attempts exceeded. Please request a new code.', 'OTP_MAX_ATTEMPTS');
      }
      if (result.reason === 'expired') {
        throw new OtpError('Verification code has expired. Please request a new one.', 'OTP_EXPIRED');
      }
      if (result.reason === 'used') {
        throw new OtpError('This verification code has already been used.', 'OTP_ALREADY_USED');
      }
      throw new OtpError('Invalid verification code.', 'OTP_INVALID');
    }

    // Patch the flag onto every live session — sessions snapshot emailVerified
    // at creation, so without this the user keeps presenting stale `false` to
    // downstream services (e.g. financial-core's workspace-creation gate)
    // until they log out and back in.
    await this.sessionStore.markEmailVerified(params.userId);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.EMAIL_VERIFIED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
  }
}
