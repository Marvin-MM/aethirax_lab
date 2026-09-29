/**
 * HTML email templates for the Auth Service.
 * All templates use inline CSS for email client compatibility.
 * Each template has HTML + plain text versions.
 */

const BRAND_COLOR = '#6366f1';
const BRAND_NAME = process.env['EMAIL_FROM_NAME'] ?? 'Aethirax';
const BASE_STYLES = `
  body { margin: 0; padding: 0; background-color: #f4f4f7; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; }
  .container { max-width: 580px; margin: 0 auto; background: #ffffff; border-radius: 8px; overflow: hidden; }
  .header { background-color: ${BRAND_COLOR}; padding: 32px 40px; text-align: center; }
  .header h1 { color: #ffffff; margin: 0; font-size: 28px; font-weight: 700; letter-spacing: -0.5px; }
  .body { padding: 40px; color: #374151; }
  .body h2 { margin: 0 0 16px; font-size: 22px; font-weight: 600; color: #111827; }
  .body p { margin: 0 0 16px; font-size: 15px; line-height: 1.6; color: #4b5563; }
  .otp-box { background: #f0f0ff; border: 2px dashed ${BRAND_COLOR}; border-radius: 8px; padding: 24px; text-align: center; margin: 24px 0; }
  .otp-code { font-size: 40px; font-weight: 800; letter-spacing: 8px; color: ${BRAND_COLOR}; font-family: 'Courier New', Courier, monospace; }
  .otp-expiry { font-size: 13px; color: #6b7280; margin-top: 8px; }
  .alert-box { background: #fff7ed; border-left: 4px solid #f97316; padding: 16px 20px; border-radius: 4px; margin: 20px 0; }
  .alert-box p { margin: 0; font-size: 14px; color: #92400e; }
  .footer { background: #f9fafb; padding: 24px 40px; text-align: center; border-top: 1px solid #e5e7eb; }
  .footer p { font-size: 12px; color: #9ca3af; margin: 0; line-height: 1.5; }
  .btn { display: inline-block; background-color: ${BRAND_COLOR}; color: #ffffff !important; text-decoration: none; padding: 12px 28px; border-radius: 6px; font-size: 15px; font-weight: 600; }
  .security-info { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 16px 20px; margin: 20px 0; font-size: 13px; color: #64748b; }
  .security-info strong { color: #374151; }
`;

/** Escapes text for safe interpolation into HTML element content and attribute values. */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function wrapHtml(content: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(BRAND_NAME)}</title>
  <style>${BASE_STYLES}</style>
</head>
<body>
  <div style="padding: 24px;">
    <div class="container">
      <div class="header">
        <h1>${escapeHtml(BRAND_NAME)}</h1>
      </div>
      <div class="body">
        ${content}
      </div>
      <div class="footer">
        <p>This email was sent by ${escapeHtml(BRAND_NAME)}. If you did not request this, please ignore this email.<br />
        &copy; ${new Date().getFullYear()} ${escapeHtml(BRAND_NAME)}. All rights reserved.</p>
      </div>
    </div>
  </div>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// Email Verification OTP
// ---------------------------------------------------------------------------

export function emailVerificationTemplate(otp: string, ipAddress: string): { html: string; text: string } {
  const html = wrapHtml(`
    <h2>Verify your email address</h2>
    <p>Thanks for signing up! Please use the following code to verify your email address.</p>
    <div class="otp-box">
      <div class="otp-code">${escapeHtml(otp)}</div>
      <div class="otp-expiry">This code expires in <strong>10 minutes</strong></div>
    </div>
    <div class="alert-box">
      <p>⚠️ If you did not create an account with ${escapeHtml(BRAND_NAME)}, please ignore this email. Your email address will not be used.</p>
    </div>
    <div class="security-info">
      <strong>Request info:</strong> This request came from IP <code>${escapeHtml(ipAddress)}</code>. 
      If this wasn't you, no action is needed — the code will expire automatically.
    </div>
  `);

  const text = `
${BRAND_NAME} — Verify Your Email

Your verification code is: ${otp}

This code expires in 10 minutes.

If you did not create an account with ${BRAND_NAME}, please ignore this email.

Request originated from IP: ${ipAddress}
  `.trim();

  return { html, text };
}

// ---------------------------------------------------------------------------
// Password Reset OTP
// ---------------------------------------------------------------------------

export function passwordResetTemplate(otp: string, ipAddress: string): { html: string; text: string } {
  const timestamp = new Date().toUTCString();
  const html = wrapHtml(`
    <h2>Reset your password</h2>
    <p>We received a request to reset the password for your ${escapeHtml(BRAND_NAME)} account. Use the code below to proceed.</p>
    <div class="otp-box">
      <div class="otp-code">${escapeHtml(otp)}</div>
      <div class="otp-expiry">This code expires in <strong>10 minutes</strong></div>
    </div>
    <div class="alert-box">
      <p>⚠️ If you did not request a password reset, someone may be trying to access your account. 
      This code will expire automatically — no action is required on your part.</p>
    </div>
    <div class="security-info">
      <p><strong>Time:</strong> ${escapeHtml(timestamp)}</p>
      <p><strong>IP Address:</strong> ${escapeHtml(ipAddress)}</p>
      <p>If this was not you, we recommend changing your password immediately after this code expires.</p>
    </div>
  `);

  const text = `
${BRAND_NAME} — Password Reset

Your password reset code is: ${otp}

This code expires in 10 minutes.

Time: ${timestamp}
IP Address: ${ipAddress}

If you did not request a password reset, you can ignore this email. The code will expire automatically.
  `.trim();

  return { html, text };
}

// ---------------------------------------------------------------------------
// Welcome Email (sent after email verification)
// ---------------------------------------------------------------------------

export function welcomeTemplate(firstName: string): { html: string; text: string } {
  const html = wrapHtml(`
    <h2>Welcome to ${escapeHtml(BRAND_NAME)}, ${escapeHtml(firstName)}! 🎉</h2>
    <p>Your email has been verified and your account is fully set up.</p>
    <p>You can now access all features of ${escapeHtml(BRAND_NAME)}. We're excited to have you on board.</p>
    <p>If you have any questions or need help, feel free to reach out to our support team.</p>
  `);

  const text = `
Welcome to ${BRAND_NAME}, ${firstName}!

Your email has been verified and your account is fully set up.

If you have any questions, feel free to reach out to our support team.
  `.trim();

  return { html, text };
}

// ---------------------------------------------------------------------------
// Password Changed Notification
// ---------------------------------------------------------------------------

export function passwordChangedTemplate(
  firstName: string,
  ipAddress: string,
  userAgent: string,
  timestamp: Date,
): { html: string; text: string } {
  const timeStr = timestamp.toUTCString();
  const html = wrapHtml(`
    <h2>Your password was changed</h2>
    <p>Hi ${escapeHtml(firstName)}, this is a security notice that your ${escapeHtml(BRAND_NAME)} account password was recently changed.</p>
    <div class="security-info">
      <p><strong>Time:</strong> ${escapeHtml(timeStr)}</p>
      <p><strong>IP Address:</strong> ${escapeHtml(ipAddress)}</p>
      <p><strong>Device:</strong> ${escapeHtml(userAgent.slice(0, 80))}</p>
    </div>
    <div class="alert-box">
      <p>⚠️ If you did not make this change, your account may be compromised. 
      <a href="${process.env['FRONTEND_URL'] ?? '#'}/auth/reset-password" style="color: #b45309; font-weight: 600;">Reset your password immediately</a>.</p>
    </div>
    <p>If this was you, no action is needed.</p>
  `);

  const text = `
${BRAND_NAME} — Password Changed

Hi ${firstName},

Your ${BRAND_NAME} account password was changed on ${timeStr} from IP ${ipAddress}.

If this was not you, reset your password immediately at: ${process.env['FRONTEND_URL'] ?? ''}/auth/reset-password

If this was you, no action is needed.
  `.trim();

  return { html, text };
}

// ---------------------------------------------------------------------------
// New Device Login Alert
// ---------------------------------------------------------------------------

export function newDeviceLoginTemplate(
  firstName: string,
  ipAddress: string,
  userAgent: string,
  timestamp: Date,
): { html: string; text: string } {
  const timeStr = timestamp.toUTCString();
  const html = wrapHtml(`
    <h2>New login from an unrecognized device</h2>
    <p>Hi ${escapeHtml(firstName)}, we noticed a login to your ${escapeHtml(BRAND_NAME)} account from a device or location we don't recognize.</p>
    <div class="security-info">
      <p><strong>Time:</strong> ${escapeHtml(timeStr)}</p>
      <p><strong>IP Address:</strong> ${escapeHtml(ipAddress)}</p>
      <p><strong>Device:</strong> ${escapeHtml(userAgent.slice(0, 80))}</p>
    </div>
    <div class="alert-box">
      <p>⚠️ If this was not you, please <a href="${process.env['FRONTEND_URL'] ?? '#'}/auth/reset-password" style="color: #b45309; font-weight: 600;">reset your password immediately</a> and revoke all sessions.</p>
    </div>
    <p>If this was you, you can safely ignore this email.</p>
  `);

  const text = `
${BRAND_NAME} — New Device Login Alert

Hi ${firstName},

We noticed a login to your account from:
- Time: ${timeStr}
- IP: ${ipAddress}
- Device: ${userAgent.slice(0, 80)}

If this wasn't you, reset your password at: ${process.env['FRONTEND_URL'] ?? ''}/auth/reset-password
  `.trim();

  return { html, text };
}

// ---------------------------------------------------------------------------
// Account Invite (stub — reserved for product invitations)
// ---------------------------------------------------------------------------

export function accountInviteTemplate(
  inviterName: string,
  inviteUrl: string,
): { html: string; text: string } {
  const html = wrapHtml(`
    <h2>You've been invited to join ${escapeHtml(BRAND_NAME)}</h2>
    <p>${escapeHtml(inviterName)} has invited you to join the ${escapeHtml(BRAND_NAME)} platform.</p>
    <p style="text-align: center; margin: 32px 0;">
      <a href="${escapeHtml(inviteUrl)}" class="btn">Accept Invitation</a>
    </p>
    <p>This invitation link will expire in 7 days. If you were not expecting this invitation, you can safely ignore this email.</p>
  `);

  const text = `
You've been invited to join ${BRAND_NAME}

${inviterName} has invited you to join the ${BRAND_NAME} platform.

Accept your invitation here: ${inviteUrl}

This invitation link expires in 7 days.
  `.trim();

  return { html, text };
}
