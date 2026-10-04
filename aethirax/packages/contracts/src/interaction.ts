/**
 * Interaction API contract (§17.3): the private API the hosted web app calls
 * to drive sign-in and account flows. The backend is the state machine; each
 * response tells the web app which step to render next.
 *
 * Types and Zod schemas only — shared by the server (validation) and the web
 * app (form schemas via Conform).
 */
import { z } from 'zod';

// ---------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------

export const INTERACTION_STEP_TYPES = [
  'show_login',
  'show_signup',
  'show_verify_email',
  'show_mfa',
  'show_terms',
  'show_link_account',
  'show_password_change',
  'show_restore_account',
  'show_logout_confirmation',
  'show_factor_review',
  'show_recovery',
  'redirect',
  'error',
] as const;
export type InteractionStepType = (typeof INTERACTION_STEP_TYPES)[number];

export interface ClientBranding {
  display_name: string;
  logo_url: string | null;
  primary_color: string | null;
  accent_color: string | null;
}

export interface LegalDocumentSummary {
  id: string;
  type: 'terms_of_service' | 'privacy_policy';
  version: string;
  content_url: string;
  is_material_change: boolean;
}

export type SecondFactorMethod = 'totp' | 'passkey' | 'recovery_code';

export type InteractionStep =
  | { type: 'show_login'; login_hint: string | null; methods: { password: boolean; passkey: boolean; social: string[] }; signup_allowed: boolean; turnstile_required: boolean }
  | { type: 'show_signup'; documents: LegalDocumentSummary[]; social: string[]; turnstile_required: boolean }
  | { type: 'show_verify_email'; masked_email: string }
  | { type: 'show_mfa'; methods: SecondFactorMethod[] }
  | { type: 'show_terms'; documents: LegalDocumentSummary[] }
  | { type: 'show_link_account'; provider: string; masked_email: string }
  | { type: 'show_password_change'; reason: 'credential_reset_required' | 'recovery' | 'policy' }
  | { type: 'show_restore_account'; hard_delete_after: string }
  | { type: 'show_logout_confirmation'; client_name: string | null }
  | { type: 'show_factor_review'; passkeys: { id: string; device_name: string; synced: boolean }[]; totp: boolean }
  | {
      type: 'show_recovery';
      stage: 'email' | 'verify_primary' | 'verify_recovery_email' | 'waiting' | 'support' | 'set_password';
      masked_email: string | null;
      masked_recovery_email: string | null;
      available_at: string | null;
    }
  | { type: 'redirect'; location: string }
  | { type: 'error'; code: string; message: string };

export interface InteractionResponse {
  interaction_id: string;
  step: InteractionStep;
  /** Render into every form of this interaction; the backend verifies it. */
  csrf_token: string;
  client: { client_id: string; branding: ClientBranding } | null;
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

const csrf = z.string().min(20).max(256);
const email = z.string().trim().email().max(320);

export const startInteractionSchema = z.object({
  purpose: z.enum(['sign_in', 'admin_sign_in', 'recovery']).default('sign_in'),
  client_id: z.string().min(1).max(128).optional(),
  return_to: z.string().url().max(2048).optional(),
});
export type StartInteractionRequest = z.infer<typeof startInteractionSchema>;

export const passwordLoginSchema = z.object({
  csrf_token: csrf,
  email,
  password: z.string().min(1).max(1024),
  remember_me: z.boolean().default(false),
  turnstile_token: z.string().max(4096).optional(),
});
export type PasswordLoginRequest = z.infer<typeof passwordLoginSchema>;

export const signupSchema = z.object({
  csrf_token: csrf,
  email,
  password: z.string().min(1).max(1024),
  first_name: z.string().trim().min(1).max(100),
  last_name: z.string().trim().min(1).max(100),
  accepted_document_ids: z.array(z.string().uuid()).max(10),
  remember_me: z.boolean().default(false),
  turnstile_token: z.string().max(4096).optional(),
});
export type SignupRequest = z.infer<typeof signupSchema>;

export const verifyCodeSchema = z.object({
  csrf_token: csrf,
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code'),
});
export type VerifyCodeRequest = z.infer<typeof verifyCodeSchema>;

export const mfaSchema = z.object({
  csrf_token: csrf,
  method: z.enum(['totp', 'recovery_code']),
  code: z.string().trim().min(6).max(64),
});
export type MfaRequest = z.infer<typeof mfaSchema>;

export const acceptTermsSchema = z.object({
  csrf_token: csrf,
  document_ids: z.array(z.string().uuid()).min(1).max(10),
});
export type AcceptTermsRequest = z.infer<typeof acceptTermsSchema>;

export const csrfOnlySchema = z.object({ csrf_token: csrf, turnstile_token: z.string().max(4096).optional() });
export type CsrfOnlyRequest = z.infer<typeof csrfOnlySchema>;

export const logoutConfirmSchema = z.object({
  csrf_token: csrf,
  /** "Sign out of all apps": revoke every grant under the session, not just the initiating client's. */
  all_apps: z.boolean().default(false),
});
export type LogoutConfirmRequest = z.infer<typeof logoutConfirmSchema>;

// ---------------------------------------------------------------------------
// Passkeys (§9). WebAuthn JSON payloads are verified by the server; the
// schema only bounds their size and shape.
// ---------------------------------------------------------------------------
const webauthnResponse = z.object({
  id: z.string().min(1).max(1400),
  rawId: z.string().min(1).max(1400),
  type: z.literal('public-key'),
  response: z.record(z.string(), z.unknown()),
  clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
  authenticatorAttachment: z.enum(['platform', 'cross-platform']).optional(),
}).passthrough();

export const passkeyLoginSchema = z.object({
  csrf_token: csrf,
  response: webauthnResponse,
  remember_me: z.boolean().default(false),
});
export type PasskeyLoginRequest = z.infer<typeof passkeyLoginSchema>;

export const passkeyAssertionSchema = z.object({
  csrf_token: csrf,
  response: webauthnResponse,
});
export type PasskeyAssertionRequest = z.infer<typeof passkeyAssertionSchema>;

export const passkeyRegistrationSchema = z.object({
  csrf_token: csrf,
  response: webauthnResponse,
  device_name: z.string().trim().max(100).optional(),
});
export type PasskeyRegistrationRequest = z.infer<typeof passkeyRegistrationSchema>;

// ---------------------------------------------------------------------------
// Account lifecycle (§10)
// ---------------------------------------------------------------------------
/** 12-digit codes are accepted with or without grouping spaces/dashes. */
const securityCode = z.string().trim().min(12).max(20);

export const newPasswordSchema = z.object({
  csrf_token: csrf,
  new_password: z.string().min(1).max(1024),
});
export type NewPasswordRequest = z.infer<typeof newPasswordSchema>;

export const factorReviewSchema = z.object({
  csrf_token: csrf,
  remove_passkey_ids: z.array(z.string().uuid()).max(50).default([]),
  remove_totp: z.boolean().default(false),
});
export type FactorReviewRequest = z.infer<typeof factorReviewSchema>;

export const recoveryEmailSchema = z.object({ csrf_token: csrf, email, turnstile_token: z.string().max(4096).optional() });
export type RecoveryEmailRequest = z.infer<typeof recoveryEmailSchema>;

/** "This wasn't me", e-mail revert and recovery cancellation: address + 12-digit code. */
export const securityCodeSchema = z.object({ email, code: securityCode, turnstile_token: z.string().max(4096).optional() });
export type SecurityCodeRequest = z.infer<typeof securityCodeSchema>;

// ---------------------------------------------------------------------------
// Social sign-in inside an interaction (§6.6, §17.3)
// ---------------------------------------------------------------------------
export const SOCIAL_PROVIDERS = ['google', 'github'] as const;
export type SocialProvider = (typeof SOCIAL_PROVIDERS)[number];

/** Response of `POST /interactions/:id/social/:provider`: send the browser to `redirect_to`. */
export interface SocialStartResponse {
  interaction_id: string;
  redirect_to: string;
}

// ---------------------------------------------------------------------------
// Password reset by e-mail code (Path A, §10.1) — no interaction or session.
// Both answers are generic: they never reveal whether an account exists.
// ---------------------------------------------------------------------------
export const passwordResetRequestSchema = z.object({ email, turnstile_token: z.string().max(4096).optional() });
export type PasswordResetRequest = z.infer<typeof passwordResetRequestSchema>;

export const passwordResetConfirmSchema = z.object({
  email,
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code'),
  new_password: z.string().min(1).max(1024),
});
export type PasswordResetConfirm = z.infer<typeof passwordResetConfirmSchema>;
