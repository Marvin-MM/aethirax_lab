/**
 * Priority 14: the single place that resolves a signed session cookie value
 * into session state — verifying the HMAC signature, resolving from Redis,
 * checking both lifetimes, and checking the cheap version-based revoke-all.
 * Consumed by BOTH the HTTP session middleware and the gRPC
 * ValidateSessionCookie handler, so there is exactly one implementation of
 * "what makes a session valid" rather than two that could drift apart.
 *
 * Callers never parse the cookie themselves — they hand over the whole
 * signed value exactly as received.
 */
import { verifyCookie } from '../../shared/crypto/cookie-signer.js';
import type { KeyLike } from '../../shared/crypto/key-ring.js';
import type { ISessionStore } from '../../ports/outbound/index.js';
import { bestEffort } from '../shared/best-effort.js';

export interface ValidateSessionCookieResult {
  valid: boolean;
  userId?: string;
  email?: string;
  emailVerified?: boolean;
  /** Authenticator Assurance Level: 1 = password-only, 2 = MFA-satisfied. */
  aal?: 1 | 2;
  mfaSatisfied?: boolean;
  authTime?: Date;
  sessionCreatedAt?: Date;
  sessionExpiresAt?: Date;
  lastStepUpAt?: Date | null;
  sessionId?: string;
  /** SESSION_NOT_FOUND | SESSION_EXPIRED | SESSION_INVALID — SESSION_STORE_UNAVAILABLE never appears here; that case throws instead (see class doc). */
  errorCode?: string;
}

export class ValidateSessionCookieUseCase {
  constructor(
    private readonly sessionStore: ISessionStore,
    private readonly cookieSecret: KeyLike,
    private readonly idleTtlSeconds: number,
    /** Priority 15: accepted alongside cookieSecret during a COOKIE_SECRET rotation window. */
    private readonly cookieSecretPrevious?: string,
  ) {}

  /**
   * Throws AuthSessionStoreUnavailableError when Redis is unreachable —
   * callers (HTTP middleware, gRPC handler) each map that to their own
   * fail-closed response (503 / SESSION_STORE_UNAVAILABLE) rather than this
   * method swallowing it into a generic `valid: false`.
   */
  async execute(signedCookieValue: string): Promise<ValidateSessionCookieResult> {
    const sessionId = await verifyCookie(signedCookieValue, this.cookieSecret, this.cookieSecretPrevious);
    if (!sessionId) {
      return { valid: false, errorCode: 'SESSION_INVALID' };
    }

    const session = await this.sessionStore.findById(sessionId);
    if (!session) {
      return { valid: false, errorCode: 'SESSION_NOT_FOUND' };
    }
    if (session.isExpired()) {
      return { valid: false, errorCode: 'SESSION_EXPIRED' };
    }

    const currentVersion = await this.sessionStore.getUserSessionVersion(session.userId);
    if (currentVersion !== null && session.isRevokedByVersion(currentVersion)) {
      return { valid: false, errorCode: 'SESSION_INVALID' };
    }

    // Fire-and-forget sliding-TTL refresh. Must never reject unhandled: a
    // Redis blip here (or the circuit breaker opening between findById and
    // refresh) would otherwise crash the process via main.ts's
    // unhandledRejection handler. Validation already succeeded; a missed
    // refresh only means the idle window isn't extended this request.
    bestEffort(this.sessionStore.refresh(sessionId, this.idleTtlSeconds));

    return {
      valid: true,
      sessionId,
      userId: session.userId,
      email: session.email,
      emailVerified: session.emailVerified,
      aal: session.aal,
      mfaSatisfied: session.aal === 2,
      authTime: session.authTime,
      sessionCreatedAt: session.createdAt,
      sessionExpiresAt: session.expiresAt,
      lastStepUpAt: session.lastStepUpAt,
    };
  }
}
