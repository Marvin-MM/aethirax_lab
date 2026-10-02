/**
 * Server error codes → user-facing copy keys (§17.6: generic,
 * non-enumerating failure messages). Unknown codes fall back to a generic
 * message; the server's own text is never shown verbatim.
 */
const MESSAGES: Record<string, string> = {
  INVALID_CREDENTIALS: 'errors.invalidCredentials',
  UNAUTHORIZED: 'errors.invalidCredentials',
  ACCOUNT_LOCKED: 'errors.tooManyAttempts',
  RATE_LIMITED: 'errors.tooManyAttempts',
  RATE_LIMIT_EXCEEDED: 'errors.tooManyAttempts',
  OTP_INVALID: 'errors.invalidCode',
  OTP_EXPIRED: 'errors.expiredCode',
  OTP_MAX_ATTEMPTS: 'errors.tooManyCodeAttempts',
  SECURITY_CODE_INVALID: 'errors.invalidSecurityCode',
  PASSKEY_VERIFICATION_FAILED: 'errors.passkeyFailed',
  PASSKEY_SIGN_IN_REQUIRED: 'errors.passkeyRequired',
  INTERACTION_NOT_FOUND: 'errors.interactionExpired',
  INTERACTION_STEP_INVALID: 'errors.interactionExpired',
  CSRF_TOKEN_INVALID: 'errors.formExpired',
  CHALLENGE_REQUIRED: 'errors.challengeRequired',
  CHALLENGE_FAILED: 'errors.challengeRequired',
  FEATURE_DISABLED: 'errors.featureDisabled',
  PASSWORD_TOO_SHORT: 'errors.passwordTooShort',
  PASSWORD_TOO_WEAK: 'errors.passwordWeak',
  PASSWORD_BREACHED: 'errors.passwordBreached',
  PASSWORD_REUSED: 'errors.passwordReused',
  LEGAL_ACCEPTANCE_REQUIRED: 'errors.acceptTerms',
  OAUTH_EMAIL_NOT_VERIFIED: 'errors.socialEmailNotVerified',
  OAUTH_CANCELLED: 'errors.socialCancelled',
  OAUTH_STATE_INVALID: 'errors.socialFailed',
  OAUTH_PROVIDER_ERROR: 'errors.socialFailed',
  OAUTH_ERROR: 'errors.socialFailed',
  UNMET_AUTHENTICATION_REQUIREMENTS: 'errors.unmetRequirements',
  STEP_UP_REQUIRED: 'errors.stepUpRequired',
  ACCOUNT_RECOVERY_PENDING: 'errors.recoveryPending',
  RECOVERY_EMAIL_SAME_AS_PRIMARY: 'errors.recoveryEmailSame',
  LAST_FACTOR_REQUIRES_LONG_PASSWORD: 'errors.lastFactor',
  PASSWORD_CHANGE_REQUIRED: 'errors.lastFactor',
  SERVICE_UNAVAILABLE: 'errors.unavailable',
  AUTH_SESSION_STORE_UNAVAILABLE: 'errors.unavailable',
  VALIDATION_ERROR: 'errors.invalidInput',
  NOT_FOUND: 'errors.notFound',
};

export function errorMessageKey(code: string): string {
  return MESSAGES[code] ?? 'errors.generic';
}
