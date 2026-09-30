/**
 * Kill switch `otp_email` (§14.5): one-time-code e-mails (verification,
 * password reset, lifecycle codes) can be switched off during an incident
 * (e.g. an OTP send burst). Security notifications are not affected: they go
 * through the security notifier, not these methods.
 */
import type { IEmailSender, SendEmailOptions } from '../../../ports/outbound/index.js';
import type { IFeatureGate } from '../ports/feature-gate.port.js';

const MESSAGE = 'Sending codes by e-mail is temporarily unavailable. Please try again later.';

export class KillSwitchedEmailSender implements IEmailSender {
  constructor(private readonly inner: IEmailSender, private readonly features: IFeatureGate) {}

  send(options: SendEmailOptions): Promise<void> {
    return this.inner.send(options);
  }

  async sendVerificationOtp(to: string, otp: string, ipAddress: string): Promise<void> {
    await this.features.assertAvailable('otp_email', MESSAGE);
    return this.inner.sendVerificationOtp(to, otp, ipAddress);
  }

  async sendPasswordResetOtp(to: string, otp: string, ipAddress: string): Promise<void> {
    await this.features.assertAvailable('otp_email', MESSAGE);
    return this.inner.sendPasswordResetOtp(to, otp, ipAddress);
  }

  sendWelcome(to: string, firstName: string): Promise<void> {
    return this.inner.sendWelcome(to, firstName);
  }

  sendPasswordChangedAlert(to: string, firstName: string, ipAddress: string, userAgent: string, timestamp: Date): Promise<void> {
    return this.inner.sendPasswordChangedAlert(to, firstName, ipAddress, userAgent, timestamp);
  }

  sendNewDeviceAlert(to: string, firstName: string, ipAddress: string, userAgent: string, timestamp: Date): Promise<void> {
    return this.inner.sendNewDeviceAlert(to, firstName, ipAddress, userAgent, timestamp);
  }

  sendAccountInvite(to: string, inviterName: string, inviteUrl: string): Promise<void> {
    return this.inner.sendAccountInvite(to, inviterName, inviteUrl);
  }
}
