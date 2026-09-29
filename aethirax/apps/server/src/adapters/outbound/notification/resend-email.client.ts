/**
 * IEmailSender adapter (Priority 13). Despite the name, this does not call
 * Resend directly — it enqueues into email_outbox and returns immediately.
 * Delivery (the actual Resend API call) happens asynchronously in
 * email-outbox.worker.ts. This is the ONLY email path in the service: no
 * SMTP, no alternative transport, no multi-provider abstraction.
 *
 * Each method maps to a `template` discriminator + a small, structured
 * `payload` — the worker renders the final HTML/text from
 * email-templates/index.ts right before sending, not at enqueue time, so a
 * template change never requires backfilling old rows.
 */
import type { IEmailSender, IEmailOutboxRepository } from '../../../ports/outbound/index.js';
import { OTP_EXPIRY_MINUTES } from '../../../shared/constants.js';
import { encryptOutboxSecret } from './outbox-payload-crypto.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';

export class ResendEmailClient implements IEmailSender {
  constructor(
    private readonly outboxRepo: IEmailOutboxRepository,
    private readonly outboxPayloadEncryptionKey: KeyLike,
  ) {}

  async send(options: { to: string; subject: string; html: string; text: string }): Promise<void> {
    await this.outboxRepo.enqueue({
      toAddress: options.to,
      template: 'generic',
      payload: { subject: options.subject, html: options.html, text: options.text },
    });
  }

  async sendVerificationOtp(to: string, otp: string, ipAddress: string): Promise<void> {
    const expiresAt = new Date(Date.now() + OTP_EXPIRY_MINUTES * 60 * 1000);
    await this.outboxRepo.enqueue({
      toAddress: to,
      template: 'verification_otp',
      payload: {
        otpEncrypted: await encryptOutboxSecret(otp, this.outboxPayloadEncryptionKey),
        otpExpiresAt: expiresAt.toISOString(),
        ipAddress,
      },
    });
  }

  async sendPasswordResetOtp(to: string, otp: string, ipAddress: string): Promise<void> {
    const expiresAt = new Date(Date.now() + OTP_EXPIRY_MINUTES * 60 * 1000);
    await this.outboxRepo.enqueue({
      toAddress: to,
      template: 'password_reset_otp',
      payload: {
        otpEncrypted: await encryptOutboxSecret(otp, this.outboxPayloadEncryptionKey),
        otpExpiresAt: expiresAt.toISOString(),
        ipAddress,
      },
    });
  }

  async sendWelcome(to: string, firstName: string): Promise<void> {
    await this.outboxRepo.enqueue({
      toAddress: to,
      template: 'welcome',
      payload: { firstName },
    });
  }

  async sendPasswordChangedAlert(
    to: string,
    firstName: string,
    ipAddress: string,
    userAgent: string,
    timestamp: Date,
  ): Promise<void> {
    await this.outboxRepo.enqueue({
      toAddress: to,
      template: 'password_changed',
      payload: { firstName, ipAddress, userAgent, timestamp: timestamp.toISOString() },
    });
  }

  async sendNewDeviceAlert(
    to: string,
    firstName: string,
    ipAddress: string,
    userAgent: string,
    timestamp: Date,
  ): Promise<void> {
    await this.outboxRepo.enqueue({
      toAddress: to,
      template: 'new_device_alert',
      payload: { firstName, ipAddress, userAgent, timestamp: timestamp.toISOString() },
    });
  }

  async sendAccountInvite(to: string, inviterName: string, inviteUrl: string): Promise<void> {
    await this.outboxRepo.enqueue({
      toAddress: to,
      template: 'account_invite',
      payload: { inviterName, inviteUrl },
    });
  }
}
