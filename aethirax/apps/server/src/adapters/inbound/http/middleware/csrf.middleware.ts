/**
 * CSRF defense (Priority 9): signed double-submit cookie + Origin check.
 *
 * - State-changing requests (POST/PATCH/PUT/DELETE) must carry a CSRF token
 *   in the `X-CSRF-Token` header that matches the `__Host-csrf` (or `csrf`
 *   over plain HTTP dev) cookie AND verifies against the current session
 *   binding (see csrf-signer.ts for why signed, not naive, double-submit).
 * - GET requests (including the OAuth callback) are never checked — the
 *   OAuth flow's CSRF protection is its one-time `state` parameter instead.
 * - Origin (falling back to Referer) must match the configured frontend
 *   origins on every state-changing request.
 * - This plugin also lazily issues a CSRF cookie when none is present or
 *   the existing one doesn't verify against the current binding, so a
 *   fresh browser session gets one from its first request. Login/signup/
 *   OAuth-callback route handlers explicitly reissue it bound to the new
 *   session right after creating that session — see setCsrfCookie below.
 */
import Elysia from 'elysia';
import {
  generateCsrfToken,
  verifyCsrfToken,
  CSRF_ANONYMOUS_BINDING,
} from '../../../../shared/crypto/csrf-signer.js';
import { CsrfError, OriginNotAllowedError } from '../../../../shared/errors/index.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';
import { effectiveCookieName, cookieAttributes } from './session.middleware.js';
import type { AuthContext, CookieSameSite } from './session.middleware.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const CSRF_COOKIE_BASE_NAME = 'csrf';

/**
 * The CSRF cookie must be READABLE by the frontend's JavaScript so it can
 * be echoed as the X-CSRF-Token header. When the SPA is served from a
 * sibling subdomain of this service (app.example.com reading a cookie set
 * by auth.example.com), that requires a `Domain=.example.com` attribute —
 * which the `__Host-` prefix forbids. So: when a cookie domain is
 * configured, the cookie uses the bare name + Domain; only a host-only
 * deployment (no COOKIE_DOMAIN) keeps the `__Host-` prefix. Losing the
 * prefix does NOT reopen the subdomain-cookie-injection hole the prefix
 * guards against — the HMAC signature binding the token to the session is
 * the actual defense there (see csrf-signer.ts).
 */
export function csrfCookieName(secure: boolean, domain: string): string {
  return domain ? CSRF_COOKIE_BASE_NAME : effectiveCookieName(CSRF_COOKIE_BASE_NAME, secure);
}

function buildCsrfCookie(params: {
  wireCookieName: string;
  token: string;
  secure: boolean;
  ttlSeconds: number;
  domain: string;
  sameSite: CookieSameSite;
}): string {
  const attrs = cookieAttributes({ secure: params.secure, sameSite: params.sameSite, domain: params.domain });
  return [
    `${params.wireCookieName}=${params.token}`,
    // Deliberately NOT HttpOnly — the frontend must read this to echo it
    // as the X-CSRF-Token header. The signature is what makes this safe.
    attrs.secureAttr,
    attrs.sameSiteAttr,
    'Path=/',
    attrs.domainAttr,
    `Max-Age=${params.ttlSeconds}`,
  ]
    .filter(Boolean)
    .join('; ');
}

/**
 * Used by login/signup/OAuth-callback handlers to rotate the CSRF cookie
 * alongside the session, and by GET /csrf to bootstrap a token for clients
 * that cannot read the cookie directly. Returns the token it set so the
 * caller can also expose it in a response body.
 */
export function setCsrfCookie(params: {
  set: { headers: Record<string, unknown> };
  sessionId: string;
  csrfSigningKey: KeyLike;
  secure: boolean;
  ttlSeconds: number;
  domain: string;
  sameSite: CookieSameSite;
}): string {
  const wireCookieName = csrfCookieName(params.secure, params.domain);
  const token = generateCsrfToken(params.sessionId, params.csrfSigningKey);
  appendSetCookie(params.set, buildCsrfCookie({
    wireCookieName,
    token,
    secure: params.secure,
    ttlSeconds: params.ttlSeconds,
    domain: params.domain,
    sameSite: params.sameSite,
  }));
  return token;
}

export function createCsrfPlugin(params: {
  csrfSigningKey: KeyLike;
  csrfSigningKeyPrevious?: string;
  secure: boolean;
  allowedOrigins: string[];
  anonymousCookieTtlSeconds: number;
  cookieDomain: string;
  sameSite: CookieSameSite;
}) {
  const wireCookieName = csrfCookieName(params.secure, params.cookieDomain);

  return new Elysia({ name: 'csrf-middleware' })
    // Runs after session-middleware in server.ts, so `auth` is available.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    .derive({ as: 'global' }, (ctx: any) => {
      const { request, cookie, set } = ctx as {
        request: Request;
        cookie: Record<string, { value?: string }>;
        set: { headers: Record<string, unknown> };
      };
      const auth = ctx.auth as AuthContext | null | undefined;
      const method = request.method.toUpperCase();
      const boundTo = auth?.sessionId ?? CSRF_ANONYMOUS_BINDING;
      const cookieToken = cookie[wireCookieName]?.value;

      if (MUTATING_METHODS.has(method)) {
        const origin = request.headers.get('origin') ?? request.headers.get('referer');
        const originAllowed = !!origin && params.allowedOrigins.some((allowed) => origin === allowed || origin.startsWith(`${allowed}/`));
        if (!originAllowed) {
          throw new OriginNotAllowedError();
        }

        const headerToken = request.headers.get('x-csrf-token');
        if (
          !headerToken ||
          !cookieToken ||
          headerToken !== cookieToken ||
          !verifyCsrfToken(cookieToken, boundTo, params.csrfSigningKey, params.csrfSigningKeyPrevious)
        ) {
          throw new CsrfError();
        }
      }

      // Lazily (re)issue when missing or stale (e.g. first-ever request, or
      // a still-anonymous token after the session middleware already
      // resolved `auth` from a cookie the client somehow has but this
      // plugin hasn't bound a CSRF token to yet).
      const currentlyValid = cookieToken && verifyCsrfToken(cookieToken, boundTo, params.csrfSigningKey, params.csrfSigningKeyPrevious);
      if (!currentlyValid) {
        const token = generateCsrfToken(boundTo, params.csrfSigningKey);
        appendSetCookie(set, buildCsrfCookie({
          wireCookieName,
          token,
          secure: params.secure,
          ttlSeconds: params.anonymousCookieTtlSeconds,
          domain: params.cookieDomain,
          sameSite: params.sameSite,
        }));
      }

      return {};
    });
}
