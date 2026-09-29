/**
 * Shared error classes for the Auth Service.
 * These errors are thrown from the application layer and translated into
 * HTTP responses by the inbound adapter's error handler.
 */

export type ErrorCode =
  | 'VALIDATION_ERROR'
  | 'INVALID_CREDENTIALS'
  | 'ACCOUNT_DEACTIVATED'
  | 'EMAIL_NOT_VERIFIED'
  | 'EMAIL_ALREADY_VERIFIED'
  | 'EMAIL_ALREADY_IN_USE'
  | 'PHONE_ALREADY_IN_USE'
  | 'USERNAME_TAKEN'
  | 'USER_NOT_FOUND'
  | 'SESSION_NOT_FOUND'
  | 'SESSION_EXPIRED'
  | 'SESSION_INVALID'
  | 'OTP_INVALID'
  | 'OTP_EXPIRED'
  | 'OTP_ALREADY_USED'
  | 'OTP_MAX_ATTEMPTS'
  | 'OAUTH_PROVIDER_ERROR'
  | 'OAUTH_STATE_INVALID'
  | 'OAUTH_PROVIDER_UNSUPPORTED'
  | 'OAUTH_EMAIL_NOT_VERIFIED'
  | 'OAUTH_ACCOUNT_ALREADY_LINKED_ELSEWHERE'
  | 'ACCOUNT_LINK_REQUIRED'
  | 'RATE_LIMIT_EXCEEDED'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'CONFLICT'
  | 'NOT_FOUND'
  | 'SERVICE_UNAVAILABLE'
  | 'CIRCUIT_OPEN'
  | 'AUTH_SESSION_STORE_UNAVAILABLE'
  | 'PASSWORD_BREACHED'
  | 'PASSWORD_CHECK_TEMPORARILY_UNAVAILABLE'
  | 'PASSWORD_UPGRADE_REQUIRED'
  | 'CSRF_TOKEN_INVALID'
  | 'ORIGIN_NOT_ALLOWED'
  | 'STEP_UP_REQUIRED'
  | 'INTERNAL_ERROR';

export class AuthError extends Error {
  public readonly code: ErrorCode;
  public readonly statusCode: number;
  public readonly isOperational: boolean;

  constructor(message: string, code: ErrorCode, statusCode: number, isOperational = true) {
    super(message);
    this.name = this.constructor.name;
    this.code = code;
    this.statusCode = statusCode;
    this.isOperational = isOperational;
    Error.captureStackTrace(this, this.constructor);
  }
}

export class ValidationError extends AuthError {
  public readonly details?: unknown;
  constructor(message: string, details?: unknown) {
    super(message, 'VALIDATION_ERROR', 400);
    this.details = details;
  }
}

export class UnauthorizedError extends AuthError {
  constructor(message = 'Authentication required') {
    super(message, 'UNAUTHORIZED', 401);
  }
}

export class ForbiddenError extends AuthError {
  constructor(message = 'Insufficient permissions') {
    super(message, 'FORBIDDEN', 403);
  }
}

export class NotFoundError extends AuthError {
  constructor(resource: string) {
    super(`${resource} not found`, 'NOT_FOUND', 404);
  }
}

export class ConflictError extends AuthError {
  constructor(message: string, code: ErrorCode = 'CONFLICT') {
    super(message, code, 409);
  }
}

export class RateLimitError extends AuthError {
  constructor(message = 'Too many requests. Please try again later.') {
    super(message, 'RATE_LIMIT_EXCEEDED', 429);
  }
}

export class ServiceUnavailableError extends AuthError {
  constructor(message = 'Service temporarily unavailable') {
    super(message, 'SERVICE_UNAVAILABLE', 503);
  }
}

export class CircuitOpenError extends AuthError {
  constructor(message = 'Dependency circuit is open') {
    super(message, 'CIRCUIT_OPEN', 503);
  }
}

/**
 * Thrown whenever the Redis session store is unreachable (circuit open).
 * There is no fallback authentication path — session validation fails closed.
 */
export class AuthSessionStoreUnavailableError extends AuthError {
  constructor(message = 'Session store is temporarily unavailable. Please try again shortly.') {
    super(message, 'AUTH_SESSION_STORE_UNAVAILABLE', 503);
  }
}

export class InvalidCredentialsError extends AuthError {
  constructor() {
    super('Invalid email or password', 'INVALID_CREDENTIALS', 401);
  }
}


/**
 * Priority 9: CSRF defense. Thrown on a missing/invalid/tampered signed
 * double-submit token, or on an Origin/Referer that isn't on the allowlist.
 */
export class CsrfError extends AuthError {
  constructor(message = 'Invalid or missing CSRF token') {
    super(message, 'CSRF_TOKEN_INVALID', 403);
  }
}

export class OriginNotAllowedError extends AuthError {
  constructor(message = 'Request origin is not allowed') {
    super(message, 'ORIGIN_NOT_ALLOWED', 403);
  }
}

/**
 * Priority 11: thrown when a sensitive operation requires a fresh re-auth
 * (step-up) within the last STEP_UP_FRESHNESS_MINUTES, and the session's
 * lastStepUpAt is missing or stale. The client should call
 * POST /auth/step-up and retry.
 */
export class StepUpRequiredError extends AuthError {
  constructor(message = 'This action requires recent re-authentication. Please verify your identity again.') {
    super(message, 'STEP_UP_REQUIRED', 403);
  }
}

export class OtpError extends AuthError {
  constructor(message: string, code: ErrorCode) {
    super(message, code, 400);
  }
}

export class SessionError extends AuthError {
  constructor(message: string, code: ErrorCode) {
    super(message, code, 401);
  }
}
