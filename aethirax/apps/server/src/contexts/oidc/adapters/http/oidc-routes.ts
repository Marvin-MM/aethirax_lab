/**
 * Public OIDC endpoints (§8) on the Aethirax origin:
 *
 *   GET  /.well-known/openid-configuration      discovery
 *   GET  /.well-known/oauth-authorization-server (RFC 8414, same document)
 *   GET  /jwks.json                              public keys (Cache-Control)
 *   GET|POST /oauth/authorize                    authorization endpoint
 *   POST /oauth/token                            token endpoint
 *   GET|POST /oauth/userinfo                     userinfo (header or RFC 6750 form body)
 *   POST /oauth/introspect                       RFC 7662 (client auth)
 *   POST /oauth/revoke                           RFC 7009 (client auth)
 *   GET|POST /oauth/end_session                  RP-initiated logout
 *
 * These endpoints do not use cookie-authenticated state changes (token,
 * introspect and revoke use client authentication; authorize/end_session are
 * top-level navigations protected by state/PKCE/interactions), so they are
 * exempt from the cookie CSRF plugin. Token responses are `no-store`.
 */
import Elysia from 'elysia';
import type { AuthorizationService, AuthorizeOutcome } from '../../application/authorization.service.js';
import type { TokenService } from '../../application/token.service.js';
import type { TokenQueryService } from '../../application/token-query.service.js';
import type { LogoutService } from '../../application/logout.service.js';
import type { ClientAuthenticator } from '../../application/client-authenticator.js';
import { OAuthError } from '../../application/client-authenticator.js';
import type { ITokenSigner } from '../../ports/oidc.ports.js';
import { SIGNING_ALGS } from '../../ports/oidc.ports.js';
import { SUPPORTED_SCOPES } from '../../domain/scopes.js';
import { ACR_AAL1, ACR_AAL2 } from '../../../credential/domain/assurance.js';
import type { SessionCookies } from '../../../session/adapters/http/session-cookies.js';
import type { ValidateSessionCookieUseCase } from '../../../../application/use-cases/validate-session-cookie.use-case.js';
import { parseCookieHeader } from '../../../../shared/http/cookies.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import { logger } from '../../../../infrastructure/logger.js';
import type { IRateLimiter } from '../../../../ports/outbound/index.js';
import { ERROR_PAGE_CSP, renderOidcErrorPage } from './error-page.js';
import type { IFeatureGate } from '../../../platform/ports/feature-gate.port.js';

export const OIDC_PATH_PREFIXES = ['/oauth/', '/.well-known/', '/jwks.json'];

export interface OidcRoutesDeps {
  issuer: string;
  jwksMaxAgeSeconds: number;
  authorization: AuthorizationService;
  tokens: TokenService;
  queries: TokenQueryService;
  logout: LogoutService;
  authenticator: ClientAuthenticator;
  signer: ITokenSigner;
  cookies: SessionCookies;
  validateCookie: ValidateSessionCookieUseCase;
  isTrustedProxy: (ip: string) => boolean;
  rateLimiter: IRateLimiter;
  limits: { tokenPerIp: number; tokenPerClient: number; introspectPerClient: number };
  /** Kill switch `client:<id>` (§14.5). */
  features?: IFeatureGate;
  /** OIDC_CONFORMANCE_CLIENT_IDS is set (never in production): also advertise client_secret_post. */
  conformanceMode?: boolean;
}

type Set = { headers: Record<string, unknown>; status?: number | string; redirect?: string };
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Ctx = { request: Request; set: Set; server: any };

const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded';
const MAX_FORM_BYTES = 16 * 1024;

export function discoveryDocument(issuer: string, options: { conformanceMode?: boolean } = {}): Record<string, unknown> {
  // client_secret_post is accepted only from conformance-test clients, so it is
  // advertised only while conformance mode is configured (refused in production).
  const tokenAuthMethods = options.conformanceMode ? ['client_secret_basic', 'client_secret_post', 'none'] : ['client_secret_basic', 'none'];
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    userinfo_endpoint: `${issuer}/oauth/userinfo`,
    jwks_uri: `${issuer}/jwks.json`,
    end_session_endpoint: `${issuer}/oauth/end_session`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    introspection_endpoint: `${issuer}/oauth/introspect`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: [...SIGNING_ALGS],
    token_endpoint_auth_methods_supported: tokenAuthMethods,
    revocation_endpoint_auth_methods_supported: ['client_secret_basic', 'none'],
    introspection_endpoint_auth_methods_supported: ['client_secret_basic'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: [...SUPPORTED_SCOPES],
    claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'acr', 'amr', 'sid', 'email', 'email_verified', 'name', 'given_name', 'family_name'],
    acr_values_supported: [ACR_AAL1, ACR_AAL2],
    prompt_values_supported: ['none', 'login', 'consent'],
    claims_parameter_supported: false,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    authorization_response_iss_parameter_supported: true,
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: true,
    frontchannel_logout_supported: false,
  };
}

export function createOidcRoutes(deps: OidcRoutesDeps) {
  const { cookies } = deps;

  async function readForm(request: Request): Promise<URLSearchParams> {
    const type = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
    if (type !== FORM_CONTENT_TYPE) throw new OAuthError('invalid_request', `Content-Type must be ${FORM_CONTENT_TYPE}.`);
    const text = await request.text();
    if (text.length > MAX_FORM_BYTES) throw new OAuthError('invalid_request', 'Request body too large.');
    const form = new URLSearchParams(text);
    // RFC 6749 §3.2: parameters must not be repeated.
    const seen = new Set<string>();
    for (const key of form.keys()) {
      if (seen.has(key) && key !== 'resource') throw new OAuthError('invalid_request', `The ${key} parameter is repeated.`);
      seen.add(key);
    }
    return form;
  }

  /** Query for GET; form body for POST (authorize and end_session accept both). */
  async function readParams(request: Request): Promise<URLSearchParams> {
    return request.method === 'POST' ? readForm(request) : new URL(request.url).searchParams;
  }

  async function browserContext(ctx: Ctx): Promise<{ ipAddress: string; userAgent: string; currentSessionSecret: string | null }> {
    const jar = parseCookieHeader(ctx.request.headers.get('cookie'));
    const raw = jar[cookies.sessionCookieName] || (cookies.legacyEnabled ? jar[cookies.legacyCookieName] : undefined) || null;
    let currentSessionSecret: string | null = null;
    if (raw) {
      const validated = await deps.validateCookie.execute(raw).catch(() => null);
      if (validated?.valid && validated.secret) currentSessionSecret = validated.secret;
    }
    return {
      ipAddress: resolveClientIp({ request: ctx.request, server: ctx.server, isTrustedProxy: deps.isTrustedProxy }),
      userAgent: (ctx.request.headers.get('user-agent') ?? '').slice(0, 512),
      currentSessionSecret,
    };
  }

  function errorPage(set: Set, error: string, description: string, status = 400): Response {
    set.status = status;
    return new Response(renderOidcErrorPage(error, description), {
      status,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': ERROR_PAGE_CSP,
        'Cache-Control': 'no-store',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
      },
    });
  }

  function redirect(location: string, extraCookies: string[] = []): Response {
    const headers = new Headers({ Location: location, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
    for (const cookie of extraCookies) headers.append('Set-Cookie', cookie);
    return new Response(null, { status: 303, headers });
  }

  /** JSON error per RFC 6749 §5.2 (plus the WWW-Authenticate challenge when applicable). */
  function oauthErrorResponse(err: unknown): Response {
    if (err instanceof OAuthError) {
      return new Response(JSON.stringify({ error: err.error, error_description: err.description }), {
        status: err.status,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache', ...err.headers },
      });
    }
    logger.error({ err }, '[OIDC] unexpected error');
    return new Response(JSON.stringify({ error: 'server_error', error_description: 'An unexpected error occurred.' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
    });
  }

  /** Sliding-window limit (§14.2); refusals are OAuth-style 429s. */
  async function limit(key: string, max: number): Promise<void> {
    const result = await deps.rateLimiter.check(key, max, 60_000);
    if (!result.allowed) {
      throw new OAuthError('rate_limited', 'Too many requests.', 429, { 'Retry-After': String(Math.max(1, Math.ceil((result.resetAt.getTime() - Date.now()) / 1000))) });
    }
  }

  async function assertClientEnabled(clientId: string): Promise<void> {
    if (deps.features && !(await deps.features.isAvailable(`client:${clientId}`))) {
      throw new OAuthError('temporarily_unavailable', 'This application is temporarily unavailable.', 503, { 'Retry-After': '60' });
    }
  }

  function clientIp(request: Request, server: unknown): string {
    return resolveClientIp({ request, server: server as never, isTrustedProxy: deps.isTrustedProxy });
  }

  function json(body: unknown, status = 200): Response {
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache' },
    });
  }

  function interactionCookie(secret: string, maxAge: number): string {
    return cookies.hostedCookie(cookies.interactionCookieName, secret, { httpOnly: true, maxAge });
  }

  async function authorize(ctx: Ctx): Promise<Response> {
    let params: URLSearchParams;
    try {
      params = await readParams(ctx.request);
    } catch (err) {
      return errorPage(ctx.set, 'invalid_request', err instanceof OAuthError ? err.description : 'Malformed request.');
    }
    const outcome: AuthorizeOutcome = await deps.authorization.authorize(params, await browserContext(ctx));
    if (outcome.kind === 'error_page') return errorPage(ctx.set, outcome.error, outcome.description);
    const extra = outcome.interactionCookie ? [interactionCookie(outcome.interactionCookie.secret, outcome.interactionCookie.maxAgeSeconds)] : [];
    return redirect(outcome.location, extra);
  }

  async function endSession(ctx: Ctx): Promise<Response> {
    let params: URLSearchParams;
    try {
      params = await readParams(ctx.request);
    } catch (err) {
      return errorPage(ctx.set, 'invalid_request', err instanceof OAuthError ? err.description : 'Malformed request.');
    }
    const outcome = await deps.logout.endSession(params, await browserContext(ctx));
    if (outcome.kind === 'error_page') return errorPage(ctx.set, outcome.error, outcome.description);
    if (outcome.kind === 'confirm') {
      return redirect(outcome.location, [interactionCookie(outcome.interactionCookie.secret, outcome.interactionCookie.maxAgeSeconds)]);
    }
    const bag: { headers: Record<string, unknown> } = { headers: {} };
    cookies.clearAll(bag);
    const cleared = bag.headers['Set-Cookie'] ?? bag.headers['set-cookie'];
    return redirect(outcome.location, Array.isArray(cleared) ? cleared.map(String) : cleared ? [String(cleared)] : []);
  }

  return new Elysia({ name: 'oidc-routes' })
    .get('/.well-known/openid-configuration', ({ set }) => {
      set.headers['Cache-Control'] = 'public, max-age=3600';
      return discoveryDocument(deps.issuer, { conformanceMode: deps.conformanceMode ?? false });
    })
    .get('/.well-known/oauth-authorization-server', ({ set }) => {
      set.headers['Cache-Control'] = 'public, max-age=3600';
      return discoveryDocument(deps.issuer, { conformanceMode: deps.conformanceMode ?? false });
    })
    .get('/jwks.json', async ({ set }) => {
      set.headers['Cache-Control'] = `public, max-age=${deps.jwksMaxAgeSeconds}`;
      set.headers['Content-Type'] = 'application/jwk-set+json';
      return JSON.stringify(await deps.signer.publicJwks());
    })
    .get('/oauth/authorize', (ctx) => authorize(ctx as unknown as Ctx))
    .post('/oauth/authorize', (ctx) => authorize(ctx as unknown as Ctx), { parse: 'none' })
    .post('/oauth/token', async ({ request, server }) => {
      try {
        await limit(`oauth-token:ip:${clientIp(request, server)}`, deps.limits.tokenPerIp);
        const form = await readForm(request);
        const client = await deps.authenticator.authenticate(request.headers.get('authorization'), form);
        await limit(`oauth-token:client:${client.clientId}`, deps.limits.tokenPerClient);
        await assertClientEnabled(client.clientId);
        return json(await deps.tokens.handle(client, form));
      } catch (err) {
        return oauthErrorResponse(err);
      }
    }, { parse: 'none' })
    .get('/oauth/userinfo', async ({ request }) => {
      try {
        return json(await deps.queries.userinfo(request.headers.get('authorization')));
      } catch (err) {
        return oauthErrorResponse(err);
      }
    })
    .post('/oauth/userinfo', async ({ request }) => {
      try {
        // RFC 6750 §2.2: the token may instead be sent as a form-encoded body
        // parameter (never in the query, and never in both places).
        let authorization = request.headers.get('authorization');
        const type = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
        if (type === FORM_CONTENT_TYPE) {
          const bodyToken = (await readForm(request)).get('access_token');
          if (bodyToken !== null) {
            if (authorization) throw new OAuthError('invalid_request', 'Send the access token in one place only.', 400);
            authorization = `Bearer ${bodyToken}`;
          }
        }
        return json(await deps.queries.userinfo(authorization));
      } catch (err) {
        return oauthErrorResponse(err);
      }
    }, { parse: 'none' })
    .post('/oauth/introspect', async ({ request }) => {
      try {
        const form = await readForm(request);
        const client = await deps.authenticator.authenticate(request.headers.get('authorization'), form);
        if (client.tokenEndpointAuthMethod === 'none') throw new OAuthError('invalid_client', 'Introspection requires a confidential client.', 401);
        await limit(`oauth-introspect:client:${client.clientId}`, deps.limits.introspectPerClient);
        await assertClientEnabled(client.clientId);
        return json(await deps.queries.introspect(client, form.get('token'), form.get('token_type_hint')));
      } catch (err) {
        return oauthErrorResponse(err);
      }
    }, { parse: 'none' })
    .post('/oauth/revoke', async ({ request }) => {
      try {
        const form = await readForm(request);
        const client = await deps.authenticator.authenticate(request.headers.get('authorization'), form);
        await limit(`oauth-revoke:client:${client.clientId}`, deps.limits.tokenPerClient);
        await assertClientEnabled(client.clientId);
        await deps.queries.revoke(client, form.get('token'), form.get('token_type_hint'));
        return new Response(null, { status: 200, headers: { 'Cache-Control': 'no-store' } });
      } catch (err) {
        return oauthErrorResponse(err);
      }
    }, { parse: 'none' })
    .get('/oauth/end_session', (ctx) => endSession(ctx as unknown as Ctx))
    .post('/oauth/end_session', (ctx) => endSession(ctx as unknown as Ctx), { parse: 'none' });
}
