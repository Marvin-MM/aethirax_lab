/**
 * Renders security notifications. Plain, factual copy; no secrets; no links
 * that perform actions (a user who did not recognise the activity is told
 * where to go, not given a one-click button).
 */
import { escapeHtml } from '../../../shared/utils/html.js';
import type { SecurityNotificationDetails, SecurityNotificationType } from '../domain/security-notification.js';

interface Copy {
  subject: string;
  lines: (d: SecurityNotificationDetails) => string[];
}

const COPY: Record<SecurityNotificationType, Copy> = {
  new_sign_in: { subject: 'New sign-in to your account', lines: () => ['Your account was signed in to from a new device or location.'] },
  password_changed: { subject: 'Your password was changed', lines: () => ['The password for your account was changed.'] },
  email_change_requested: { subject: 'E-mail change requested', lines: (d) => [`A request was made to change your account e-mail address${d.maskedAddress ? ` to ${d.maskedAddress}` : ''}. The change only completes once the new address is verified.`] },
  email_changed: { subject: 'Your e-mail address was changed', lines: (d) => [`Your account e-mail address was changed${d.maskedAddress ? ` to ${d.maskedAddress}` : ''}.`] },
  recovery_email_change_requested: { subject: 'Recovery e-mail change requested', lines: (d) => [`A request was made to set your recovery e-mail address${d.maskedAddress ? ` to ${d.maskedAddress}` : ''}. It only takes effect once that address is verified.`] },
  recovery_email_changed: { subject: 'Your recovery e-mail was changed', lines: (d) => [`Your recovery e-mail address is now ${d.maskedAddress ?? 'set'}.`] },
  recovery_email_removed: { subject: 'Your recovery e-mail was removed', lines: () => ['The recovery e-mail address was removed from your account.'] },
  phone_changed: { subject: 'Your phone number was changed', lines: (d) => [`The verified phone number on your account was changed${d.maskedAddress ? ` to ${d.maskedAddress}` : ''}.`] },
  totp_added: { subject: 'Authenticator app added', lines: () => ['An authenticator app was added as a second factor on your account.'] },
  totp_removed: { subject: 'Authenticator app removed', lines: () => ['An authenticator app was removed from your account.'] },
  passkey_added: { subject: 'Passkey added', lines: (d) => [`A passkey${d.device ? ` (${d.device})` : ''} was added to your account.`] },
  passkey_removed: { subject: 'Passkey removed', lines: (d) => [`A passkey${d.device ? ` (${d.device})` : ''} was removed from your account.`] },
  recovery_codes_regenerated: { subject: 'Recovery codes regenerated', lines: () => ['New recovery codes were generated. Your previous codes no longer work.'] },
  recovery_code_used: { subject: 'A recovery code was used', lines: () => ['One of your recovery codes was used to sign in.'] },
  all_sessions_revoked: { subject: 'You were signed out everywhere', lines: () => ['All sessions for your account were signed out.'] },
  recovery_started: { subject: 'Account recovery started', lines: (d) => [`Account recovery was started for your account. It becomes available${d.availableAt ? ` after ${d.availableAt}` : ' after a waiting period'}.`, 'If you did not start this, cancel it with the cancellation code below.'] },
  recovery_halfway: { subject: 'Account recovery in progress', lines: (d) => [`An account recovery request is halfway through its waiting period${d.availableAt ? ` and completes after ${d.availableAt}` : ''}.`] },
  recovery_final_notice: { subject: 'Account recovery completes within 24 hours', lines: (d) => [`An account recovery request becomes available${d.availableAt ? ` at ${d.availableAt}` : ' within 24 hours'}.`] },
  recovery_completed: { subject: 'Account recovery completed', lines: () => ['Account recovery was completed. All second factors were removed and all sessions were signed out.'] },
  recovery_cancelled: { subject: 'Account recovery cancelled', lines: () => ['The account recovery request for your account was cancelled.'] },
  deletion_scheduled: { subject: 'Account deletion scheduled', lines: (d) => [`Your account is scheduled for deletion${d.availableAt ? ` on ${d.availableAt}` : ''}. Sign in and choose "restore my account" before then to cancel.`] },
  refresh_token_reuse: { subject: 'Suspicious sign-in activity blocked', lines: (d) => [`A stolen or replayed sign-in token was detected${d.clientName ? ` for ${d.clientName}` : ''}. That sign-in was revoked.`] },
  new_app_authorized: { subject: 'New app signed in with your account', lines: (d) => [`${d.clientName ?? 'An application'} was authorized to use your account for the first time.`] },
  signup_attempt_existing_account: { subject: 'Sign-up attempt with your e-mail', lines: () => ['Someone tried to create an account with this e-mail address. You already have an account; no new account was created.'] },
  security_lockdown: { subject: 'Your account was locked down', lines: () => ['You reported activity you did not recognise. Every session and connected app was signed out.', 'Next time you sign in you will set a new password and review your second factors.'] },
  email_change_reverted: { subject: 'E-mail change reverted', lines: () => ['A recent e-mail address change on your account was reverted. Every session and connected app was signed out.', 'Next time you sign in you will set a new password.'] },
  account_restored: { subject: 'Account deletion cancelled', lines: () => ['Your account was restored and is no longer scheduled for deletion.'] },
};

export function renderSecurityNotification(
  brandName: string,
  type: SecurityNotificationType,
  occurredAt: string,
  details: SecurityNotificationDetails,
  codes: { reportCode?: string; cancelCode?: string; revertCode?: string } = {},
): { subject: string; html: string; text: string } {
  const { reportCode } = codes;
  const copy = COPY[type];
  const lines = copy.lines(details);
  if (codes.cancelCode) lines.push(`To cancel this recovery request, go to the account recovery page and enter this cancellation code: ${codes.cancelCode}`);
  if (codes.revertCode) lines.push(`If you did not make this change, go to the account security page and choose "Undo e-mail change", then enter this code (valid for 7 days): ${codes.revertCode}`);
  const facts: string[] = [`Time: ${occurredAt}`];
  if (details.ipAddress) facts.push(`IP address: ${details.ipAddress}`);
  if (details.device) facts.push(`Device: ${details.device}`);
  if (details.location) facts.push(`Location: ${details.location}`);
  const footer = reportCode
    ? `If this wasn't you, go to the account security page and choose "This wasn't me", then enter this code: ${reportCode}`
    : "If this wasn't you, sign in and review your account security settings.";

  const text = [`${brandName} — ${copy.subject}`, '', ...lines, '', ...facts, '', footer].join('\n');
  const html = [
    `<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:560px;margin:0 auto;padding:24px;color:#1a1a2e">`,
    `<h2 style="margin:0 0 16px">${escapeHtml(copy.subject)}</h2>`,
    ...lines.map((l) => `<p>${escapeHtml(l)}</p>`),
    `<ul>${facts.map((f) => `<li>${escapeHtml(f)}</li>`).join('')}</ul>`,
    `<p style="border-top:1px solid #eee;padding-top:12px">${escapeHtml(footer)}</p>`,
    `<p style="color:#888;font-size:12px">${escapeHtml(brandName)}</p>`,
    '</div>',
  ].join('');
  return { subject: `${brandName} — ${copy.subject}`, html, text };
}
