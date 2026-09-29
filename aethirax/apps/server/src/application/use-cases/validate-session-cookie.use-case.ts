/**
 * Resolves a session cookie VALUE (exactly as the browser sent it) into
 * session state. Shared by the HTTP session middleware and the legacy gRPC
 * ValidateSessionCookie method, so there is one implementation of "what
 * makes a cookie valid".
 *
 * Two cookie formats are accepted:
 *   - the hosted-UI cookie (`__Host-aethirax_session`): the raw 256-bit
 *     session secret;
 *   - the legacy shared-domain cookie (`COOKIE_NAME`, legacy direct-auth
 *     API, decision D12): the secret HMAC-signed with the rotatable cookie
 *     key ring (`kid.b64(secret).sig`).
 *
 * Callers never parse cookies themselves.
 */
import { verifyCookie } from '../../shared/crypto/cookie-signer.js';
import type { KeyLike } from '../../shared/crypto/key-ring.js';
import { looksLikeSessionSecret, type SessionService } from '../../contexts/session/application/session.service.js';
import type { SsoSession } from '../../contexts/session/domain/sso-session.js';

export interface ValidateSessionCookieResult {
  valid: boolean;
  session?: SsoSession;
  /** The decoded secret (for session rotation by the caller). Never logged or returned by APIs. */
  secret?: string;
  /** Which cookie format carried the secret. */
  format?: 'hosted' | 'legacy_signed';
  /** SESSION_NOT_FOUND | SESSION_EXPIRED | SESSION_INVALID. Store outages throw instead. */
  errorCode?: string;
}

export class ValidateSessionCookieUseCase {
  constructor(
    private readonly sessions: SessionService,
    private readonly cookieSecret: KeyLike,
    /** Accepted alongside cookieSecret during a COOKIE_SECRET rotation window. */
    private readonly cookieSecretPrevious?: string,
  ) {}

  /**
   * Throws AuthSessionStoreUnavailableError when Redis is unreachable —
   * each caller maps that to its own fail-closed response.
   */
  async execute(cookieValue: string): Promise<ValidateSessionCookieResult> {
    const decoded = await this.decode(cookieValue);
    if (!decoded) return { valid: false, errorCode: 'SESSION_INVALID' };

    const result = await this.sessions.validate(decoded.secret);
    if (!result.valid) return { valid: false, errorCode: result.reason };
    return { valid: true, session: result.session, secret: decoded.secret, format: decoded.format };
  }

  private async decode(cookieValue: string): Promise<{ secret: string; format: 'hosted' | 'legacy_signed' } | null> {
    if (!cookieValue) return null;
    if (cookieValue.includes('.')) {
      const secret = await verifyCookie(cookieValue, this.cookieSecret, this.cookieSecretPrevious);
      return secret ? { secret, format: 'legacy_signed' } : null;
    }
    return looksLikeSessionSecret(cookieValue) ? { secret: cookieValue, format: 'hosted' } : null;
  }
}
