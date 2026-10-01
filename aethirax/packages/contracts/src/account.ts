/**
 * Account portal contract (§17.5): `/internal/interaction/v1/account/*`.
 *
 * Authenticated by the user's Aethirax session cookie (forwarded by the web
 * app). Every mutation carries the CSRF token from the last read; sensitive
 * ones also need a fresh step-up (`STEP_UP_REQUIRED` otherwise).
 */
import { z } from 'zod';

const csrf = z.string().min(20).max(256);
const email = z.string().trim().email().max(320);

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------
export interface StepUpView {
  fresh: boolean;
  expires_at: string | null;
  methods: ('passkey' | 'password')[];
  password_requires_code: boolean;
}

export interface SecurityView {
  csrf_token: string;
  step_up: StepUpView;
  password: { set: boolean };
  passkeys: { id: string; device_name: string; synced: boolean; created_at: string; last_used_at: string | null }[];
  totp: { enabled: boolean };
  recovery_codes: { remaining: number };
  recovery_email: { email: string | null; verified: boolean; pending_email: string | null };
}

export interface AccountOverview {
  csrf_token: string;
  profile: {
    sub: string;
    email: string;
    email_verified: boolean;
    first_name: string;
    last_name: string;
    avatar_url: string | null;
    created_at: string;
  };
  security: { totp_enabled: boolean; passkeys: number; recovery_codes_remaining: number; recovery_email_set: boolean; password_set: boolean };
  /** A Path B recovery request is waiting: changes to factors and addresses are frozen. */
  recovery_pending: boolean;
}

export interface ClientSummary {
  client_id: string;
  name: string;
  logo_url: string | null;
}

export interface SessionView {
  handle: string;
  is_current: boolean;
  device: string;
  location: string | null;
  ip_address: string | null;
  created_at: string;
  last_active_at: string;
  class: 'standard' | 'remembered' | 'admin';
  acr: string;
  apps: (ClientSummary & { last_used_at: string })[];
}

export interface AppView extends ClientSummary {
  first_authorized_at: string;
  last_used_at: string;
  scopes: string[];
}

export interface ActivityItem {
  id: string;
  type: string;
  occurred_at: string;
  ip_address: string | null;
  device: string | null;
  client_id: string | null;
}

export interface ActivityPage {
  items: ActivityItem[];
  next_cursor: string | null;
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------
export const csrfRequestSchema = z.object({ csrf_token: csrf });
export type CsrfRequest = z.infer<typeof csrfRequestSchema>;

export const passwordStepUpSchema = z.object({
  csrf_token: csrf,
  password: z.string().min(1).max(1024),
  /** Authenticator or recovery code, when the account has TOTP. */
  code: z.string().trim().min(6).max(64).optional(),
});
export type PasswordStepUpRequest = z.infer<typeof passwordStepUpSchema>;

export const profileUpdateSchema = z.object({
  csrf_token: csrf,
  first_name: z.string().trim().min(1, 'Enter your first name').max(100),
  last_name: z.string().trim().min(1, 'Enter your last name').max(100),
});
export type ProfileUpdateRequest = z.infer<typeof profileUpdateSchema>;

/** Change (current password required) or, for an account without one, set a password. */
export const passwordChangeSchema = z.object({
  csrf_token: csrf,
  current_password: z.string().max(1024).optional(),
  new_password: z.string().min(1, 'Enter a new password').max(1024),
});
export type PasswordChangeRequest = z.infer<typeof passwordChangeSchema>;

export const renamePasskeySchema = z.object({
  csrf_token: csrf,
  device_name: z.string().trim().min(1, 'Enter a name').max(100),
});
export type RenamePasskeyRequest = z.infer<typeof renamePasskeySchema>;

export const totpActivateSchema = z.object({
  csrf_token: csrf,
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code'),
});
export type TotpActivateRequest = z.infer<typeof totpActivateSchema>;

export const recoveryEmailChangeSchema = z.object({ csrf_token: csrf, email });
export type RecoveryEmailChangeRequest = z.infer<typeof recoveryEmailChangeSchema>;

export const codeConfirmSchema = z.object({
  csrf_token: csrf,
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code'),
});
export type CodeConfirmRequest = z.infer<typeof codeConfirmSchema>;

export interface TotpSetupResponse {
  secret: string;
  otpauth_uri: string;
  /** Server-rendered SVG (no client-side QR library). */
  qr_svg: string;
}

export interface RecoveryCodesResponse {
  /** Shown exactly once. */
  recovery_codes: string[];
}
