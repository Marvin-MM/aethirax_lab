/**
 * Phone verification use cases.
 * - SendPhoneVerificationUseCase: generates OTP, sends SMS via Africa's Talking
 * - ConfirmPhoneVerificationUseCase: ACID transaction OTP verification
 */
import type {
  IUserRepository,
  IVerificationRepository,
  ISmsSender,
  IAuditLogRepository,
  IRateLimiter,
  IOtpHasher,
  ICacheStore,
} from '../../ports/outbound/index.js';
import { PhoneNumber } from '../../domain/value-objects/phone-number.js';
import { generateOtp, getOtpExpiresAt } from '../../shared/crypto/otp-generator.js';
import { AuditEventType } from '../../shared/types/index.js';
import type { ISecurityNotifier } from '../../contexts/notification/ports/security-notifier.port.js';
import { maskPhone } from '../../contexts/notification/domain/security-notification.js';
import { RateLimitError, OtpError, NotFoundError, ConflictError } from '../../shared/errors/index.js';
import { OTP_EXPIRY_MINUTES, OTP_MAX_ATTEMPTS, OTP_ATTEMPT_KEY_PREFIX } from '../../shared/constants.js';

// ---------------------------------------------------------------------------
// Send Phone Verification
// ---------------------------------------------------------------------------
export class SendPhoneVerificationUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly verificationRepo: IVerificationRepository,
    private readonly smsSender: ISmsSender,
    private readonly auditRepo: IAuditLogRepository,
    private readonly rateLimiter: IRateLimiter,
    private readonly otpHasher: IOtpHasher,
    private readonly config: {
      verifyPhoneRateMax: number;
      verifyPhoneRateWindowMs: number;
    },
  ) {}

  async execute(params: {
    userId: string;
    phoneNumber?: string; // Optional — uses existing if not provided
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const rateResult = await this.rateLimiter.check(
      `verify-phone:${params.userId}`,
      this.config.verifyPhoneRateMax,
      this.config.verifyPhoneRateWindowMs,
    );
    if (!rateResult.allowed) {
      throw new RateLimitError('Too many SMS verification requests. Please try again later.');
    }

    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');

    // Determine phone number to use. Priority 10: users.phone_number is
    // NEVER written here — only on confirmed verification (see
    // ConfirmPhoneVerificationUseCase). Writing it eagerly would let an
    // attacker "squat" any number just by starting verification, blocking
    // its real owner from ever registering it (a DoS via the unique
    // constraint). The pending number lives only in the phone_verifications
    // row created below.
    let phoneValue: string;
    if (params.phoneNumber) {
      const phone = PhoneNumber.create(params.phoneNumber);
      phoneValue = phone.value;

      // Only a CONFIRMED owner blocks reuse — an unverified pending
      // verification for the same number never does.
      const taken = await this.userRepo.existsByPhone(phoneValue);
      if (taken) {
        throw new ConflictError('This phone number is already associated with another account', 'PHONE_ALREADY_IN_USE');
      }
    } else if (user.phoneNumber) {
      phoneValue = user.phoneNumber;
    } else {
      throw new OtpError('No phone number associated with this account. Please provide a phone number.', 'VALIDATION_ERROR' as never);
    }

    const otp = generateOtp();
    const otpHash = await this.otpHasher.hash(otp);

    await this.verificationRepo.createPhoneVerification({
      id: crypto.randomUUID(),
      userId: params.userId,
      phoneNumber: phoneValue,
      otpHash,
      otpSecretKid: this.otpHasher.currentKid?.() ?? 'v1',
      expiresAt: getOtpExpiresAt(OTP_EXPIRY_MINUTES),
      ipAddress: params.ipAddress,
    });

    await this.smsSender.sendOtp(phoneValue, otp);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.PHONE_VERIFICATION_SENT,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { phoneNumber: phoneValue.slice(0, -4) + '****' },
    });
  }
}

// ---------------------------------------------------------------------------
// Confirm Phone Verification
// ---------------------------------------------------------------------------
export class ConfirmPhoneVerificationUseCase {
  constructor(
    private readonly verificationRepo: IVerificationRepository,
    private readonly auditRepo: IAuditLogRepository,
    private readonly otpHasher: IOtpHasher,
    private readonly cacheStore: ICacheStore,
    private readonly notifier?: ISecurityNotifier,
  ) {}

  async execute(params: {
    userId: string;
    otp: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const result = await this.verificationRepo.verifyPhoneOtpTransaction({
      userId: params.userId,
      verifyFn: async (otpHash: string, otpSecretKid: string) => {
        // Not reset by regeneration — see ConfirmEmailVerificationUseCase.
        const attemptKey = `${OTP_ATTEMPT_KEY_PREFIX}:phone:${params.userId}`;
        const attempts = await this.cacheStore.incr(attemptKey, OTP_EXPIRY_MINUTES * 60);
        // Authenticated flow — accurate max-attempts error is safe here
        // (userId comes from the caller's own session).
        if (attempts > OTP_MAX_ATTEMPTS) {
          throw new OtpError('Maximum verification attempts exceeded. Please request a new code.', 'OTP_MAX_ATTEMPTS');
        }
        return this.otpHasher.verify(otpHash, params.otp, otpSecretKid);
      },
      onSuccess: async (_tx) => {
        await this.cacheStore.del(`${OTP_ATTEMPT_KEY_PREFIX}:phone:${params.userId}`);
      },
    });

    if (!result.success) {
      if (result.reason === 'phone_taken') {
        throw new ConflictError('This phone number is already associated with another account', 'PHONE_ALREADY_IN_USE');
      }
      throw new OtpError(
        result.reason === 'expired'
          ? 'Verification code has expired. Please request a new one.'
          : 'Invalid verification code.',
        result.reason === 'expired' ? 'OTP_EXPIRED' : 'OTP_INVALID',
      );
    }

    const eventId = crypto.randomUUID();
    void this.auditRepo.create({
      id: eventId,
      userId: params.userId,
      eventType: AuditEventType.PHONE_VERIFIED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      ...(result.previousPhone && { metadata: { changed: true } }),
    });

    // Replacing a verified number is a security-relevant change: tell the
    // account owner by e-mail (a first verification is not).
    if (result.previousPhone && result.email) {
      await this.notifier?.notify({
        type: 'phone_changed',
        userId: params.userId,
        recipients: [result.email],
        occurredAt: new Date(),
        eventId,
        details: { ipAddress: params.ipAddress, maskedAddress: maskPhone(result.phoneNumber) },
      });
    }
  }
}
