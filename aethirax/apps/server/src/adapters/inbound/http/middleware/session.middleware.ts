/**
 * Session middleware for Elysia.
 * Extracts the session cookie, verifies its signature, fetches from Redis,
 * and attaches user context to all protected routes via Elysia's `derive`.
 */
import Elysia from 'elysia';
import { signCookie } from '../../../../shared/crypto/cookie-signer.js';
import { AuthError, UnauthorizedError } from '../../../../shared/errors/index.js';
import type { ISessionStore } from '../../../../ports/outbound/index.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';
import { ValidateSessionCookieUseCase } from '../../../../application/use-cases/validate-session-cookie.use-case.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';

export interface AuthContext {
  userId: string;
  email: string;
  sessionId: string;
  emailVerified: boolean;
  /** Authenticator Assurance Level: 1 = password-only, 2 = MFA-satisfied. */
  aal: 1 | 2;
  lastStepUpAt: Date | null;
}

/**
 * The __Host- cookie prefix (requires Secure, Path=/, no Domain attribute)
 * is used for cookies that are only ever read by the service that set them.
 * The session cookie is NOT one of these: it's a platform-wide SSO cookie —
 * being logged into one HyLab product must mean being logged into all of
 * them without re-authenticating, which requires a shared `Domain=.<root>`
 * cookie that browsers send to every subdomain. `__Host-` is incompatible
 * with that (it forbids a Domain attribute entirely and restricts the
 * cookie to the exact host that set it), so the session cookie always uses
 * the bare name + Domain attribute — see setSessionCookie/clearSessionCookie
 * below. CSRF's own cookie (csrf.middleware.ts) is single-service and still
 * uses this prefix.
 */
export function effectiveCookieName(baseName: string, secure: boolean): string {
  return secure ? `__Host-${baseName}` : baseName;
}

export type CookieSameSite = 'lax' | 'strict' | 'none';

/**
 * Shared Set-Cookie attribute rules for the session and CSRF cookies:
 *  - SameSite=None is only valid with Secure — browsers silently reject a
 *    `SameSite=None` cookie without it, so Secure is forced on.
 *  - An empty domain means host-only: the Domain attribute is omitted
 *    entirely (an empty `Domain=` is undefined behavior per RFC 6265).
 */
export function cookieAttributes(params: {
  secure: boolean;
  sameSite: CookieSameSite;
  domain: string;
}): { secureAttr: string; sameSiteAttr: string; domainAttr: string } {
  const secure = params.secure || params.sameSite === 'none';
  const sameSiteValue = params.sameSite === 'none' ? 'None' : params.sameSite === 'strict' ? 'Strict' : 'Lax';
  return {
    secureAttr: secure ? 'Secure' : '',
    sameSiteAttr: `SameSite=${sameSiteValue}`,
    domainAttr: params.domain ? `Domain=${params.domain}` : '',
  };
}

export function createSessionPlugin(
  sessionStore: ISessionStore,
  cookieName: string,
  cookieSecret: KeyLike,
  idleTtlSeconds: number,
  secure: boolean,
  cookieDomain: string,
  sameSite: CookieSameSite = 'lax',
  cookieSecretPrevious?: string,
  isAccountActive?: (userId: string) => Promise<boolean>,
) {
  const wireCookieName = cookieName;
  const attrs = cookieAttributes({ secure, sameSite, domain: cookieDomain });
  const clearCookieHeader = [
    `${wireCookieName}=`,
    'HttpOnly',
    attrs.secureAttr,
    attrs.sameSiteAttr,
    'Max-Age=0',
    'Path=/',
    attrs.domainAttr,
  ]
    .filter(Boolean)
    .join('; ');
  // Priority 14: the exact same resolution logic the gRPC ValidateSessionCookie
  // handler uses — one implementation of "what makes a session valid."
  const validateSessionCookie = new ValidateSessionCookieUseCase(sessionStore, cookieSecret, idleTtlSeconds, cookieSecretPrevious);

  return new Elysia({ name: 'session-middleware' })
    .derive({ as: 'global' }, async ({ cookie, set }): Promise<{ auth: AuthContext | null }> => {
      const rawCookieValue = cookie[wireCookieName]?.value;
      const cookieValue = typeof rawCookieValue === 'string' && rawCookieValue ? rawCookieValue : null;

      if (!cookieValue) {
        return { auth: null };
      }

      // Sessions live only in Redis. If the Redis circuit breaker is open,
      // this throws AuthSessionStoreUnavailableError, which propagates to
      // the global error handler as a 503 — there is no fallback
      // authentication path.
      const result = await validateSessionCookie.execute(cookieValue);

      if (!result.valid) {
        // Tampered/expired/revoked — clear it.
        appendSetCookie(set, clearCookieHeader);
        return { auth: null };
      }

      if (isAccountActive && !(await isAccountActive(result.userId!))) {
        appendSetCookie(set, clearCookieHeader);
        return { auth: null };
      }

      return {
        auth: {
          userId: result.userId!,
          email: result.email!,
          sessionId: result.sessionId!,
          emailVerified: result.emailVerified ?? false,
          aal: result.aal ?? 1,
          lastStepUpAt: result.lastStepUpAt ?? null,
        },
      };
    });
}

/**
 * Guard that throws 401 if auth context is missing.
 */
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

/**
 * Sets the session cookie on the response with proper security attributes.
 * Always carries a `Domain` attribute (e.g. `.pitbox.fun`) and the bare
 * cookie name — never the `__Host-` prefix — so the browser sends it to
 * every first-party HyLab subdomain (financial-core, and future services)
 * for platform-wide SSO: logging into one HyLab product must not require
 * logging into another separately. See effectiveCookieName()'s doc comment
 * for why `__Host-` is incompatible with that requirement.
 */
export async function setSessionCookie(params: {
  set: { headers: Record<string, string | undefined> };
  cookieName: string;
  sessionId: string;
  cookieSecret: KeyLike;
  ttlSeconds: number;
  domain: string;
  secure: boolean;
  /**
   * Default 'lax', not Strict: the OAuth provider callback and the explicit
   * account-link callback arrive as cross-site top-level navigations
   * (accounts.google.com / github.com → this service). Strict would omit
   * the session cookie on those requests, which breaks the link flow
   * (OAuthCallbackUseCase must see the initiating user's session) and logs
   * users "out" on any external deep link. Lax still withholds the cookie
   * on all cross-site subresource/POST requests; state-changing routes are
   * additionally covered by the signed double-submit CSRF token + Origin
   * check (csrf.middleware.ts). 'none' exists only as a stopgap for a
   * cross-site frontend — see env.ts COOKIE_SAMESITE.
   */
  sameSite?: CookieSameSite;
}): Promise<void> {
  const signedValue = await signCookie(params.sessionId, params.cookieSecret);
  const attrs = cookieAttributes({ secure: params.secure, sameSite: params.sameSite ?? 'lax', domain: params.domain });

  const cookieOptions = [
    `${params.cookieName}=${signedValue}`,
    'HttpOnly',
    attrs.secureAttr,
    attrs.sameSiteAttr,
    'Path=/',
    attrs.domainAttr,
    `Max-Age=${params.ttlSeconds}`,
  ]
    .filter(Boolean)
    .join('; ');

  appendSetCookie(params.set, cookieOptions);
}

/**
 * Clears the session cookie. Attributes must match what was used to set it
 * (name, Secure, Path, Domain) or the browser will not remove it.
 */
export function clearSessionCookie(params: {
  set: { headers: Record<string, string | undefined> };
  cookieName: string;
  domain: string;
  secure: boolean;
  sameSite?: CookieSameSite;
}): void {
  const attrs = cookieAttributes({ secure: params.secure, sameSite: params.sameSite ?? 'lax', domain: params.domain });
  const cookieOptions = [
    `${params.cookieName}=`,
    'HttpOnly',
    attrs.secureAttr,
    attrs.sameSiteAttr,
    'Max-Age=0',
    'Path=/',
    attrs.domainAttr,
  ]
    .filter(Boolean)
    .join('; ');

  appendSetCookie(params.set, cookieOptions);
}
