/**
 * Renders an email_outbox row's (template, payload) into a final
 * subject/html/text, right before sending (Priority 13) — keeping the
 * outbox payload small and structured, and meaning a template wording
 * change never requires backfilling old rows.
 */
import {
  emailVerificationTemplate,
  passwordResetTemplate,
  welcomeTemplate,
  passwordChangedTemplate,
  newDeviceLoginTemplate,
  accountInviteTemplate,
} from './email-templates/index.js';

import { SECURITY_NOTIFICATION_TEMPLATE } from '../../../contexts/notification/adapters/outbox-security-notifier.js';
import { renderSecurityNotification } from '../../../contexts/notification/adapters/render-security-notification.js';
import { SECURITY_NOTIFICATION_TYPES, type SecurityNotificationDetails, type SecurityNotificationType } from '../../../contexts/notification/domain/security-notification.js';

function isSecurityNotificationType(value: unknown): value is SecurityNotificationType {
  return typeof value === 'string' && (SECURITY_NOTIFICATION_TYPES as readonly string[]).includes(value);
}

export interface RenderedEmail {
  subject: string;
  html: string;
  text: string;
}

export function renderOutboxEmail(brandName: string, template: string, payload: Record<string, unknown>): RenderedEmail {
  switch (template) {
    case SECURITY_NOTIFICATION_TEMPLATE: {
      const type = payload['type'];
      if (!isSecurityNotificationType(type)) throw new Error('Unknown security notification type');
      return renderSecurityNotification(
        brandName,
        type,
        String(payload['occurredAt'] ?? ''),
        (payload['details'] ?? {}) as SecurityNotificationDetails,
        {
          ...(typeof payload['reportCode'] === 'string' && { reportCode: payload['reportCode'] }),
          ...(typeof payload['cancelCode'] === 'string' && { cancelCode: payload['cancelCode'] }),
          ...(typeof payload['revertCode'] === 'string' && { revertCode: payload['revertCode'] }),
        },
      );
    }
    case 'generic': {
      return {
        subject: payload['subject'] as string,
        html: payload['html'] as string,
        text: payload['text'] as string,
      };
    }
    case 'verification_otp': {
      const { html, text } = emailVerificationTemplate(payload['otp'] as string, payload['ipAddress'] as string);
      return { subject: `${brandName} — Verify your email address`, html, text };
    }
    case 'password_reset_otp': {
      const { html, text } = passwordResetTemplate(payload['otp'] as string, payload['ipAddress'] as string);
      return { subject: `${brandName} — Password reset code`, html, text };
    }
    case 'welcome': {
      const { html, text } = welcomeTemplate(payload['firstName'] as string);
      return { subject: `Welcome to ${brandName}!`, html, text };
    }
    case 'password_changed': {
      const { html, text } = passwordChangedTemplate(
        payload['firstName'] as string,
        payload['ipAddress'] as string,
        payload['userAgent'] as string,
        new Date(payload['timestamp'] as string),
      );
      return { subject: `${brandName} — Your password was changed`, html, text };
    }
    case 'new_device_alert': {
      const { html, text } = newDeviceLoginTemplate(
        payload['firstName'] as string,
        payload['ipAddress'] as string,
        payload['userAgent'] as string,
        new Date(payload['timestamp'] as string),
      );
      return { subject: `${brandName} — New login from unrecognized device`, html, text };
    }
    case 'account_invite': {
      const { html, text } = accountInviteTemplate(payload['inviterName'] as string, payload['inviteUrl'] as string);
      return { subject: `You've been invited to join ${brandName}`, html, text };
    }
    default:
      throw new Error(`Unknown email template: ${template}`);
  }
}

/** Fields containing raw secrets that must never remain at rest once a row is delivered. */
const SENSITIVE_PAYLOAD_KEYS = [
  'otp', 'otpEncrypted',
  // Phase 6 codes ("this wasn't me" report, recovery cancellation, e-mail revert).
  'reportCode', 'reportCodeEncrypted', 'cancelCode', 'cancelCodeEncrypted', 'revertCode', 'revertCodeEncrypted',
];

export function redactSensitivePayloadFields(payload: Record<string, unknown>): Record<string, unknown> {
  const redacted = { ...payload };
  for (const key of SENSITIVE_PAYLOAD_KEYS) {
    if (key in redacted) redacted[key] = '[REDACTED]';
  }
  return redacted;
}
