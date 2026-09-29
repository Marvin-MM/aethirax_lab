/**
 * CSRF defence: signed double-submit token + Origin check.
 *
 * - State-changing requests (POST/PATCH/PUT/DELETE) must send the token in
 *   `X-CSRF-Token`, matching a CSRF cookie (hosted `__Host-aethirax_csrf` or
 *   the legacy readable cookie) AND carrying a valid HMAC bound to the
 *   current session's public handle (or to "anonymous" before sign-in).
 *   Rotating the session therefore rotates the token.
 * - Origin (falling back to Referer) must be on the allowlist: the
 *   configured product origins plus the Aethirax public origin itself.
 * - GET requests are never checked (OAuth-style flows use one-time `state`).
 * - A missing or stale token is lazily re-issued.
 * - Bearer-token APIs (Account API) and OAuth endpoints authenticate without
 *   cookies and are exempt; they are mounted with their own guards.
 */
import Elysia from 'elysia';
import { verifyCsrfToken, CSRF_ANONYMOUS_BINDING } from '../../../../shared/crypto/csrf-signer.js';
import { CsrfError, OriginNotAllowedError } from '../../../../shared/errors/index.js';
import type { AuthContext } from './session.middleware.js';
import type { SessionCookies } from '../../../../contexts/session/adapters/http/session-cookies.js';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function isOriginAllowed(request: Request, allowedOrigins: readonly string[]): boolean {
  const origin = request.headers.get('origin') ?? request.headers.get('referer');
  return !!origin && allowedOrigins.some((allowed) => origin === allowed || origin.startsWith(`${allowed}/`));
}

export function createCsrfPlugin(params: {
  cookies: SessionCookies;
  allowedOrigins: string[];
  /** Path prefixes that do not use cookie authentication (bearer/OAuth endpoints). */
  exemptPathPrefixes?: string[];
}) {
  const { cookies } = params;
  const exempt = params.exemptPathPrefixes ?? [];

  return new Elysia({ name: 'csrf-middleware' })
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    .derive({ as: 'global' }, (ctx: any) => {
      const { request, cookie, set } = ctx as {
        request: Request;
        cookie: Record<string, { value?: string }>;
        set: { headers: Record<string, unknown> };
      };
      const path = new URL(request.url).pathname;
      if (exempt.some((prefix) => path.startsWith(prefix))) return {};

      const auth = ctx.auth as AuthContext | null | undefined;
      const boundTo = auth?.sessionHandle ?? CSRF_ANONYMOUS_BINDING;
      const cookieTokens = [cookie[cookies.csrfCookieName]?.value, cookie[cookies.legacyCsrfCookieName]?.value]
        .filter((v): v is string => typeof v === 'string' && v.length > 0);

      if (MUTATING_METHODS.has(request.method.toUpperCase())) {
        if (!isOriginAllowed(request, params.allowedOrigins)) throw new OriginNotAllowedError();
        const headerToken = request.headers.get('x-csrf-token');
        const matches = !!headerToken && cookieTokens.includes(headerToken) && verifyCsrfToken(headerToken, boundTo, cookies.csrfKeyRing);
        if (!matches) throw new CsrfError();
      }

      const currentlyValid = cookieTokens.some((t) => verifyCsrfToken(t, boundTo, cookies.csrfKeyRing));
      if (!currentlyValid) cookies.issueCsrf(set, auth?.sessionHandle ?? null);
      return {};
    });
}
