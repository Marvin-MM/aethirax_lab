/**
 * Stable error-code vocabulary shared by the Aethirax server and its clients
 * (the hosted UI and any product consuming the HTTP APIs).
 *
 * Codes are part of the public contract: add new codes freely, but never
 * rename or remove one that has shipped.
 */
export const ERROR_CODES = [
  'VALIDATION_ERROR',
  'INVALID_CREDENTIALS',
  'ACCOUNT_DEACTIVATED',
  'EMAIL_NOT_VERIFIED',
  'EMAIL_ALREADY_VERIFIED',
  'EMAIL_ALREADY_IN_USE',
  'PHONE_ALREADY_IN_USE',
  'USERNAME_TAKEN',
  'USER_NOT_FOUND',
  'SESSION_NOT_FOUND',
  'SESSION_EXPIRED',
  'SESSION_INVALID',
  'OTP_INVALID',
  'OTP_EXPIRED',
  'OTP_ALREADY_USED',
  'OTP_MAX_ATTEMPTS',
  'OAUTH_PROVIDER_ERROR',
  'OAUTH_STATE_INVALID',
  'OAUTH_PROVIDER_UNSUPPORTED',
  'OAUTH_EMAIL_NOT_VERIFIED',
  'OAUTH_ACCOUNT_ALREADY_LINKED_ELSEWHERE',
  'ACCOUNT_LINK_REQUIRED',
  'RATE_LIMIT_EXCEEDED',
  'UNAUTHORIZED',
  'FORBIDDEN',
  'CONFLICT',
  'NOT_FOUND',
  'SERVICE_UNAVAILABLE',
  'CIRCUIT_OPEN',
  'AUTH_SESSION_STORE_UNAVAILABLE',
  'PASSWORD_BREACHED',
  'PASSWORD_CHECK_TEMPORARILY_UNAVAILABLE',
  'PASSWORD_UPGRADE_REQUIRED',
  'CSRF_TOKEN_INVALID',
  'ORIGIN_NOT_ALLOWED',
  'STEP_UP_REQUIRED',
  'INTERNAL_ERROR',
  // Phase 2+
  'PASSWORD_CHANGE_REQUIRED',
  'RECOVERY_EMAIL_SAME_AS_PRIMARY',
  'LEGAL_ACCEPTANCE_REQUIRED',
  'LEGAL_DOCUMENT_NOT_CURRENT',
  'FEATURE_DISABLED',
  // Phase 3+: interactions
  'INTERACTION_NOT_FOUND',
  'INTERACTION_STEP_INVALID',
  'UNMET_AUTHENTICATION_REQUIREMENTS',
  // Phase 5+: passkeys
  'PASSKEY_VERIFICATION_FAILED',
  'PASSKEY_SIGN_IN_REQUIRED',
  // Phase 6+: account lifecycle
  'ACCOUNT_DELETION_SCHEDULED',
  'ACCOUNT_RECOVERY_PENDING',
  'SECURITY_CODE_INVALID',
  // Phase 10+: platform
  'IDEMPOTENCY_KEY_REUSED',
  'IDEMPOTENCY_KEY_IN_PROGRESS',
  'CHALLENGE_REQUIRED',
  'CHALLENGE_FAILED',
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

/** Standard error envelope returned by every Aethirax JSON API (non-OAuth). */
export interface ErrorEnvelope {
  success: false;
  error: {
    code: ErrorCode;
    message: string;
    details?: unknown;
  };
}
