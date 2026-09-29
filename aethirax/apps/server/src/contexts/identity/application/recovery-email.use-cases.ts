/**
 * Recovery e-mail (§6.4): one optional address per user, used only for
 * account recovery (Phase 6) and security notifications — never a login
 * identifier.
 *
 * - Must differ from the primary e-mail.
 * - Adding or changing it requires step-up (enforced by the inbound adapter,
 *   exactly like other step-up-gated operations) and 6-digit verification of
 *   the NEW recovery address. The active value is untouched until verified.
 * - The primary e-mail is notified of every request, change and removal.
 * - Frozen while a Path B recovery request is waiting (sensitive-change guard).
 */
import type {
  IAuditLogRepository,
  ICacheStore,
  IEmailSender,
  IOtpHasher,
  IRateLimiter,
  IUserRepository,
  IVerificationRepository,
} from '../../../ports/outbound/index.js';
import type { IRecoveryEmailRepository } from '../ports/recovery-email.port.js';
import type { ISensitiveChangeGuard } from '../ports/sensitive-change-guard.port.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import { maskEmail } from '../../notification/domain/security-notification.js';
import { Email } from '../../../domain/value-objects/email.js';
import { AuthError, NotFoundError, OtpError, RateLimitError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import { generateOtp, getOtpExpiresAt } from '../../../shared/crypto/otp-generator.js';
import { OTP_ATTEMPT_KEY_PREFIX, OTP_EXPIRY_MINUTES, OTP_MAX_ATTEMPTS } from '../../../shared/constants.js';
import { throwForOtpFailure } from '../../../application/shared/otp-result.js';

export interface RecoveryEmailView {
  email: string | null;
  verified: boolean;
  /** Masked pending address, if a change is awaiting verification. */
  pendingEmail: string | null;
}

interface RequestContext {
  ipAddress: string;
  userAgent: string;
}

const REQUEST_RATE_MAX = 5;
const REQUEST_RATE_WINDOW_MS = 60 * 60 * 1000;

export class RecoveryEmailService {
  constructor(
    private readonly users: IUserRepository,
    private readonly recoveryEmails: IRecoveryEmailRepository,
    private readonly verifications: IVerificationRepository,
    private readonly otpHasher: IOtpHasher,
    private readonly emailSender: IEmailSender,
    private readonly notifier: ISecurityNotifier,
    private readonly audit: IAuditLogRepository,
    private readonly rateLimiter: IRateLimiter,
    private readonly cache: ICacheStore,
    private readonly guard: ISensitiveChangeGuard,
  ) {}

  async get(userId: string): Promise<RecoveryEmailView> {
    const record = await this.recoveryEmails.findByUserId(userId);
    return {
      email: record?.email ?? null,
      verified: record?.verifiedAt !== null && record?.verifiedAt !== undefined,
      pendingEmail: record?.pendingEmail ? maskEmail(record.pendingEmail) : null,
    };
  }

  /** Step-up required (caller). Sends a 6-digit code to the new address and notifies the primary address. */
  async requestChange(userId: string, rawEmail: string, ctx: RequestContext): Promise<void> {
    const user = await this.users.findById(userId);
    if (!user) throw new NotFoundError('User');
    await this.guard.assertAllowed(userId, 'recovery_email');

    const email = Email.create(rawEmail);
    if (email.value === user.email.toLowerCase()) {
      throw new AuthError('The recovery e-mail must differ from your account e-mail.', 'RECOVERY_EMAIL_SAME_AS_PRIMARY', 400);
    }

    const rate = await this.rateLimiter.check(`recovery-email:${userId}`, REQUEST_RATE_MAX, REQUEST_RATE_WINDOW_MS);
    if (!rate.allowed) throw new RateLimitError();

    const now = new Date();
    await this.recoveryEmails.setPending(userId, email.value, now);

    const otp = generateOtp();
    await this.verifications.createEmailVerification({
      id: crypto.randomUUID(),
      userId,
      type: 'recovery_email',
      otpHash: await this.otpHasher.hash(otp),
      otpSecretKid: this.otpHasher.currentKid?.() ?? 'v1',
      expiresAt: getOtpExpiresAt(OTP_EXPIRY_MINUTES),
      ipAddress: ctx.ipAddress,
    });
    await this.emailSender.sendVerificationOtp(email.value, otp, ctx.ipAddress);

    const eventId = crypto.randomUUID();
    await this.notifier.notify({
      type: 'recovery_email_change_requested',
      userId,
      recipients: [user.email],
      occurredAt: now,
      eventId,
      details: { maskedAddress: maskEmail(email.value), ipAddress: ctx.ipAddress },
    });
    await this.audit.create({
      id: eventId,
      userId,
      eventType: AuditEventType.RECOVERY_EMAIL_CHANGE_REQUESTED,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      severity: 'warning',
    });
  }

  /** Verifies the code sent to the pending address and activates it. */
  async confirmChange(userId: string, otp: string, ctx: RequestContext): Promise<void> {
    const user = await this.users.findById(userId);
    if (!user) throw new NotFoundError('User');
    await this.guard.assertAllowed(userId, 'recovery_email');

    const pending = await this.recoveryEmails.findByUserId(userId);
    if (!pending?.pendingEmail) {
      throw new OtpError('No recovery e-mail change is pending.', 'OTP_INVALID');
    }

    const attemptKey = `${OTP_ATTEMPT_KEY_PREFIX}:recovery_email:${userId}`;
    const promotedRef: { email: string | null } = { email: null };
    const result = await this.verifications.verifyEmailOtpTransaction({
      userId,
      type: 'recovery_email',
      verifyFn: async (otpHash, kid) => {
        const attempts = await this.cache.incr(attemptKey, OTP_EXPIRY_MINUTES * 60);
        if (attempts > OTP_MAX_ATTEMPTS) {
          throw new OtpError('Maximum verification attempts exceeded. Please request a new code.', 'OTP_MAX_ATTEMPTS');
        }
        return this.otpHasher.verify(otpHash, otp, kid);
      },
      onSuccess: async (tx) => {
        promotedRef.email = await this.recoveryEmails.promotePending(userId, new Date(), tx);
      },
    });
    if (!result.success) throwForOtpFailure(result.reason);
    await this.cache.del(attemptKey);

    const eventId = crypto.randomUUID();
    await this.notifier.notify({
      type: 'recovery_email_changed',
      userId,
      recipients: [user.email],
      occurredAt: new Date(),
      eventId,
      details: { ...(promotedRef.email ? { maskedAddress: maskEmail(promotedRef.email) } : {}), ipAddress: ctx.ipAddress },
    });
    await this.audit.create({
      id: eventId,
      userId,
      eventType: AuditEventType.RECOVERY_EMAIL_CHANGED,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      severity: 'warning',
    });
  }

  /** Step-up required (caller). */
  async remove(userId: string, ctx: RequestContext): Promise<void> {
    const user = await this.users.findById(userId);
    if (!user) throw new NotFoundError('User');
    await this.guard.assertAllowed(userId, 'recovery_email');
    const existing = await this.recoveryEmails.findByUserId(userId);
    if (!existing) return;
    await this.recoveryEmails.remove(userId);

    const eventId = crypto.randomUUID();
    await this.notifier.notify({ type: 'recovery_email_removed', userId, recipients: [user.email], occurredAt: new Date(), eventId, details: { ipAddress: ctx.ipAddress } });
    await this.audit.create({
      id: eventId,
      userId,
      eventType: AuditEventType.RECOVERY_EMAIL_REMOVED,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      severity: 'warning',
    });
  }
}
