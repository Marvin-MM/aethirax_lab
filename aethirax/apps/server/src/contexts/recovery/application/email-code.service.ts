/**
 * 6-digit e-mail codes for lifecycle flows (forced credential reset, Path B
 * recovery). Same guarantees as the verification flows: HMAC-hashed with a
 * key id, 10-minute expiry, single use, verified in a row-locked
 * transaction, attempt cap that a new code does not reset, send rate limit.
 */
import type {
  EmailVerificationType,
  IAuditLogRepository,
  ICacheStore,
  IEmailSender,
  IOtpHasher,
  IRateLimiter,
  IVerificationRepository,
} from '../../../ports/outbound/index.js';
import { generateOtp, getOtpExpiresAt } from '../../../shared/crypto/otp-generator.js';
import { OtpError, RateLimitError } from '../../../shared/errors/index.js';
import { OTP_ATTEMPT_KEY_PREFIX, OTP_EXPIRY_MINUTES, OTP_MAX_ATTEMPTS } from '../../../shared/constants.js';
import { AuditEventType } from '../../../shared/types/index.js';

export type LifecycleCodeType = Extract<EmailVerificationType, 'credential_reset' | 'account_recovery_primary' | 'account_recovery_secondary' | 'account_recovery_complete'>;

export interface CodeRequestMeta {
  ipAddress: string;
  userAgent: string;
}

export class EmailCodeService {
  constructor(
    private readonly deps: {
      verifications: IVerificationRepository;
      emailSender: IEmailSender;
      otpHasher: IOtpHasher;
      rateLimiter: IRateLimiter;
      cache: ICacheStore;
      audit: IAuditLogRepository;
      sendRate: { max: number; windowMs: number };
    },
  ) {}

  async send(userId: string, type: LifecycleCodeType, to: string, meta: CodeRequestMeta): Promise<void> {
    const rate = await this.deps.rateLimiter.check(`lifecycle-code:${type}:${userId}`, this.deps.sendRate.max, this.deps.sendRate.windowMs);
    if (!rate.allowed) throw new RateLimitError('Too many codes requested. Please try again later.');
    const otp = generateOtp();
    await this.deps.verifications.createEmailVerification({
      id: crypto.randomUUID(),
      userId,
      type,
      otpHash: await this.deps.otpHasher.hash(otp),
      otpSecretKid: this.deps.otpHasher.currentKid?.() ?? 'v1',
      expiresAt: getOtpExpiresAt(OTP_EXPIRY_MINUTES),
      ipAddress: meta.ipAddress,
    });
    await this.deps.emailSender.sendVerificationOtp(to, otp, meta.ipAddress);
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.EMAIL_VERIFICATION_SENT,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      metadata: { purpose: type },
    });
  }

  /** Throws a generic OtpError on any failure. */
  async verify(userId: string, type: LifecycleCodeType, code: string): Promise<void> {
    const attemptKey = `${OTP_ATTEMPT_KEY_PREFIX}:${type}:${userId}`;
    const result = await this.deps.verifications.verifyEmailOtpTransaction({
      userId,
      type,
      verifyFn: async (otpHash, kid) => {
        const attempts = await this.deps.cache.incr(attemptKey, OTP_EXPIRY_MINUTES * 60);
        if (attempts > OTP_MAX_ATTEMPTS) return false;
        return this.deps.otpHasher.verify(otpHash, code, kid);
      },
      onSuccess: async () => {
        await this.deps.cache.del(attemptKey);
      },
    });
    if (!result.success) throw new OtpError('Invalid or expired code.', 'OTP_INVALID');
  }
}
