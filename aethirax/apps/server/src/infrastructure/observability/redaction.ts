/**
 * Deep, case-insensitive redaction of secret-bearing fields for logs (and,
 * later, trace attributes). pino's path-based `redact` only reaches fixed
 * depths; this walks the whole object, so a secret nested anywhere (inside
 * an error's metadata, a request body, a payload) is still censored.
 *
 * Add every new sensitive field name here (operating rule: extend the
 * redaction serializer for every new sensitive field).
 */
export const REDACTED = '[REDACTED]';

/** Compared after lower-casing and removing '-', '_' and '.'. */
const SENSITIVE_KEYS = new Set(
  [
    // passwords
    'password', 'passwordHash', 'currentPassword', 'newPassword', 'oldPassword',
    // tokens and codes
    'token', 'accessToken', 'refreshToken', 'idToken', 'logoutToken', 'preAuthToken', 'bearer',
    'idTokenHint', 'logoutTokenEncrypted', 'clientAssertion',
    'otp', 'otpHash', 'otpEncrypted', 'mfaCode', 'totp', 'totpCode', 'verificationCode',
    'recoveryCode', 'recoveryCodes', 'codeHash', 'authorizationCode', 'codeVerifier',
    'reportCode', 'cancelCode', 'cancellationCode', 'revertCode',
    // sessions, cookies, CSRF
    'sessionId', 'sessionSecret', 'signedCookieValue', 'cookie', 'cookies', 'setCookie',
    'csrf', 'csrfToken', 'xCsrfToken', 'browserBinding', 'bindingHash',
    // keys and secrets
    'secret', 'secretEncrypted', 'secretHash', 'clientSecret', 'serviceSecret', 'xServiceSecret',
    'apiKey', 'xApiKey', 'privateKey', 'privateKeyEncrypted', 'privateJwk', 'webhookSecret', 'signingSecret',
    'authorization', 'proxyAuthorization', 'xInternalSecret', 'internalSecret',
  ].map(normalizeKey),
);

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[-_.]/g, '');
}

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEYS.has(normalizeKey(key));
}

/** Returns a redacted deep copy. Cycles and very deep nesting are cut off safely. */
export function redactDeep(value: unknown, depth = 0, seen: WeakSet<object> = new WeakSet()): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (depth > 12) return '[Truncated]';
  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  if (Array.isArray(value)) return value.map((item) => redactDeep(item, depth + 1, seen));
  if (value instanceof Date) return value;
  if (value instanceof Error) {
    return redactDeep({ type: value.name, message: value.message, stack: value.stack, ...(value as unknown as Record<string, unknown>) }, depth + 1, seen);
  }

  const out: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    out[key] = isSensitiveKey(key) && child !== null && child !== undefined && child !== '' ? REDACTED : redactDeep(child, depth + 1, seen);
  }
  return out;
}
