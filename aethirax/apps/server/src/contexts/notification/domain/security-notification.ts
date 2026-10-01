/**
 * Security notifications (§10.5). Sent through the outbox and Resend.
 *
 * Rules: never contain secrets; never contain links that perform actions.
 * From Phase 6 every notification also carries a 12-digit "this wasn't me"
 * report code (added by the notifier, never by callers).
 */
export const SECURITY_NOTIFICATION_TYPES = [
  'new_sign_in',
  'password_changed',
  'email_change_requested',
  'email_changed',
  'recovery_email_change_requested',
  'recovery_email_changed',
  'recovery_email_removed',
  'phone_changed',
  'totp_added',
  'totp_removed',
  'passkey_added',
  'passkey_removed',
  'recovery_codes_regenerated',
  'recovery_code_used',
  'all_sessions_revoked',
  'recovery_started',
  'recovery_halfway',
  'recovery_final_notice',
  'recovery_completed',
  'recovery_cancelled',
  'deletion_scheduled',
  'refresh_token_reuse',
  'new_app_authorized',
  'signup_attempt_existing_account',
  'security_lockdown',
  'email_change_reverted',
  'account_restored',
] as const;

export type SecurityNotificationType = (typeof SECURITY_NOTIFICATION_TYPES)[number];

/** Non-secret context rendered into the message. */
export interface SecurityNotificationDetails {
  ipAddress?: string;
  device?: string;
  location?: string;
  clientName?: string;
  /** ISO timestamp, e.g. when a recovery request becomes available. */
  availableAt?: string;
  /** The address involved in a change, shown masked to the recipient. */
  maskedAddress?: string;
}

/** One-time codes printed in a notification (plaintext only until delivery). */
export interface SecurityNotificationCodes {
  /** 12-digit Path B cancellation code (§10.1). */
  cancelCode?: string;
  /** 12-digit e-mail change revert code, sent to the OLD address (§10.3). */
  revertCode?: string;
}

export interface SecurityNotification {
  type: SecurityNotificationType;
  userId: string;
  /** Each recipient gets its own outbox row (and, from Phase 6, its own report code). */
  recipients: string[];
  occurredAt: Date;
  /** Stable id of the triggering event; makes enqueueing idempotent. */
  eventId: string;
  details?: SecurityNotificationDetails;
  codes?: SecurityNotificationCodes;
}

/** "+256700123456" → "*********3456". */
export function maskPhone(phone: string): string {
  const digits = phone.replace(/\D/g, '');
  return digits.length <= 4 ? '****' : `${'*'.repeat(digits.length - 4)}${digits.slice(-4)}`;
}

/** "ada@example.com" → "a**@example.com". */
export function maskEmail(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return '***';
  return `${local[0]}${'*'.repeat(Math.max(2, local.length - 1))}@${domain}`;
}
