/**
 * Session middleware: resolves the browser's SSO session for every request.
 *
 * Cookie precedence: the hosted `__Host-aethirax_session` cookie, then the
 * legacy shared-domain cookie (legacy direct-auth API, decision D12).
 *
 * Transition (§7.3): a valid legacy cookie seen on the Aethirax origin gets
 * the hosted cookie re-issued on the same response; the legacy cookie is
 * cleared only once the legacy API is switched off
 * (LEGACY_DIRECT_AUTH_API_ENABLED=false), because existing consumers still
 * read it.
 *
 * Sessions live only in Redis. When the Redis circuit breaker is open,
 * validation throws AuthSessionStoreUnavailableError → 503. There is no
 * fallback authentication path.
 */
import Elysia from 'elysia';
import { AuthError, UnauthorizedError } from '../../../../shared/errors/index.js';
import type { ValidateSessionCookieUseCase } from '../../../../application/use-cases/validate-session-cookie.use-case.js';
import type { SessionCookies } from '../../../../contexts/session/adapters/http/session-cookies.js';
import type { SessionClass } from '../../../../contexts/session/domain/session-class.js';
import type { Acr, AmrValue } from '../../../../contexts/credential/domain/assurance.js';
import type { AccountStateService } from '../../../../application/services/account-state.service.js';

export type { CookieSameSite } from '../../../../contexts/session/adapters/http/session-cookies.js';

export interface AuthContext {
  userId: string;
  email: string;
  emailVerified: boolean;
  /** Public session handle (APIs, audit, CSRF binding). Never authenticates. */
  sessionHandle: string;
  sessionClass: SessionClass;
  /** Legacy numeric assurance level: 1 or 2. */
  aal: 1 | 2;
  acr: Acr;
  amr: AmrValue[];
  authTime: Date;
  lastStepUpAt: Date | null;
  /**
   * The session secret from the cookie — needed only to rotate the session.
   * Never log it, never return it.
   */
  sessionSecret: string;
}

export function createSessionPlugin(deps: {
  validateCookie: ValidateSessionCookieUseCase;
  accountState: AccountStateService;
  cookies: SessionCookies;
}) {
  const { cookies } = deps;

  return new Elysia({ name: 'session-middleware' })
    .derive({ as: 'global' }, async ({ cookie, set }): Promise<{ auth: AuthContext | null }> => {
      const hostedRaw = cookie[cookies.sessionCookieName]?.value;
      const legacyRaw = cookie[cookies.legacyCookieName]?.value;
      const hosted = typeof hostedRaw === 'string' && hostedRaw ? hostedRaw : null;
      const legacy = typeof legacyRaw === 'string' && legacyRaw ? legacyRaw : null;
      if (!hosted && !legacy) return { auth: null };

      let result = hosted ? await deps.validateCookie.execute(hosted) : null;
      if (hosted && !result?.valid) cookies.clearHosted(set);
      if ((!result || !result.valid) && legacy) {
        result = await deps.validateCookie.execute(legacy);
        if (!result.valid) cookies.clearLegacy(set);
      }
      if (!result?.valid || !result.session || !result.secret) return { auth: null };

      const session = result.session;
      const account = await deps.accountState.get(session.userId);
      if (!account?.isActive) {
        cookies.clearAll(set);
        return { auth: null };
      }

      // Legacy cookie only: move the browser onto the hosted cookie.
      if (result.format === 'legacy_signed' && !hosted) {
        cookies.reissueHostedSession(set, result.secret, session.sessionClass);
        if (!cookies.legacyEnabled) cookies.clearLegacy(set);
      }

      const authn = session.authentication;
      return {
        auth: {
          userId: session.userId,
          email: session.email,
          emailVerified: session.emailVerified,
          sessionHandle: session.handle,
          sessionClass: session.sessionClass,
          aal: authn.aal,
          acr: authn.acr,
          amr: authn.amr,
          authTime: authn.authTime,
          lastStepUpAt: authn.lastStepUpAt,
          sessionSecret: result.secret,
        },
      };
    });
}

/** Guard that throws 401 if auth context is missing. */
export function requireAuth(auth: AuthContext | null): AuthContext {
  if (!auth) {
    throw new UnauthorizedError('Authentication required. Please log in.');
  }
  return auth;
}

export function requireVerifiedEmail(auth: AuthContext): AuthContext {
  if (!auth.emailVerified) {
    throw new AuthError('Verify your email address before accessing this resource.', 'EMAIL_NOT_VERIFIED', 403);
  }
  return auth;
}
