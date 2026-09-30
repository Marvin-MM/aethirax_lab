/**
 * Account API (§11): `/api/account/v1/*` on the public origin.
 *
 * - Bearer access tokens only (no cookies, so no CSRF surface). The token
 *   must be an Aethirax `at+jwt` whose `aud` is exactly the Account API
 *   resource (RFC 8707) and which carries the endpoint's scope. Revocation
 *   of the token's grant, the jti denylist and the user's status are all
 *   checked, not just the signature.
 * - Rate-limited per user and per client.
 * - Revocation endpoints require `auth_time` within the last 12 hours;
 *   otherwise an RFC 9470 `insufficient_user_authentication` challenge with
 *   a `max_age` hint tells the product to re-authenticate the user.
 * - Errors follow RFC 6750 (`WWW-Authenticate: Bearer …`).
 */
import Elysia from 'elysia';
import type { AccountApiService, AccountCaller } from '../../application/account-api.service.js';
import type { TokenQueryService } from '../../../oidc/application/token-query.service.js';
import type { AccountApiScope } from '../../../oidc/domain/scopes.js';
import type { IRateLimiter } from '../../../../ports/outbound/index.js';
import { AuthError } from '../../../../shared/errors/index.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import { logger } from '../../../../infrastructure/logger.js';
import type { IFeatureGate } from '../../../platform/ports/feature-gate.port.js';

export const ACCOUNT_API_PREFIX = '/api/account/v1';
/** §11.3: revocations need an authentication within the last 12 hours. */
export const REVOCATION_MAX_AUTH_AGE_SECONDS = 12 * 60 * 60;

export interface AccountApiDeps {
  /** The Account API resource identifier (null: the API is not enabled). */
  resource: string | null;
  service: AccountApiService;
  tokens: TokenQueryService;
  rateLimiter: IRateLimiter;
  limits: { perUserPerMinute: number; perClientPerMinute: number };
  isTrustedProxy: (ip: string) => boolean;
  /** Kill switches `account_api` and `client:<id>` (§14.5). */
  features?: IFeatureGate;
}

class BearerChallenge extends Error {
  constructor(readonly status: number, readonly challenge: Record<string, string>, readonly body: Record<string, string>) {
    super(body['error_description'] ?? body['error'] ?? 'unauthorized');
  }
}

function challengeHeader(params: Record<string, string>): string {
  return `Bearer realm="aethirax", ${Object.entries(params).map(([k, v]) => `${k}="${v.replace(/"/g, "'")}"`).join(', ')}`;
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Ctx = { request: Request; params: Record<string, string>; query: Record<string, string | undefined>; server: any };

export function createAccountApi(deps: AccountApiDeps) {
  async function authorize(ctx: Ctx, scope: AccountApiScope, opts: { recentAuth?: boolean } = {}): Promise<AccountCaller> {
    if (!deps.resource) throw new BearerChallenge(404, {}, { error: 'not_found', error_description: 'The Account API is not enabled.' });
    if (deps.features && !(await deps.features.isAvailable('account_api'))) {
      throw new BearerChallenge(503, {}, { error: 'temporarily_unavailable', error_description: 'The Account API is temporarily unavailable.' });
    }
    const header = ctx.request.headers.get('authorization') ?? '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    if (!token) throw new BearerChallenge(401, {}, { error: 'invalid_request', error_description: 'Bearer token required.' });

    const verified = await deps.tokens.verifyAccessToken(token);
    if (!verified) throw new BearerChallenge(401, { error: 'invalid_token' }, { error: 'invalid_token', error_description: 'The access token is invalid.' });
    const { claims } = verified;
    if (claims['aud'] !== deps.resource) {
      throw new BearerChallenge(401, { error: 'invalid_token', error_description: 'Token audience is not the Account API.' }, { error: 'invalid_token', error_description: 'Token audience is not the Account API.' });
    }
    const scopes = String(claims['scope'] ?? '').split(' ');
    if (!scopes.includes(scope)) {
      throw new BearerChallenge(403, { error: 'insufficient_scope', scope }, { error: 'insufficient_scope', error_description: `The ${scope} scope is required.` });
    }
    const clientId = String(claims['client_id']);
    const userId = verified.user.id;
    if (deps.features && !(await deps.features.isAvailable(`client:${clientId}`))) {
      throw new BearerChallenge(503, {}, { error: 'temporarily_unavailable', error_description: 'This application is temporarily unavailable.' });
    }

    const [perUser, perClient] = await Promise.all([
      deps.rateLimiter.check(`account-api:user:${userId}`, deps.limits.perUserPerMinute, 60_000),
      deps.rateLimiter.check(`account-api:client:${clientId}`, deps.limits.perClientPerMinute, 60_000),
    ]);
    if (!perUser.allowed || !perClient.allowed) {
      throw new BearerChallenge(429, {}, { error: 'rate_limited', error_description: 'Too many requests.' });
    }

    if (opts.recentAuth) {
      const authTime = Number(claims['auth_time']);
      if (!Number.isFinite(authTime) || Date.now() / 1000 - authTime > REVOCATION_MAX_AUTH_AGE_SECONDS) {
        // RFC 9470: step-up challenge with a max_age hint.
        throw new BearerChallenge(401, {
          error: 'insufficient_user_authentication',
          error_description: 'A more recent authentication is required.',
          max_age: String(REVOCATION_MAX_AUTH_AGE_SECONDS),
        }, { error: 'insufficient_user_authentication', error_description: 'A more recent authentication is required.' });
      }
    }

    return {
      userId,
      sid: typeof claims['sid'] === 'string' ? claims['sid'] : null,
      clientId,
      ipAddress: resolveClientIp({ request: ctx.request, server: ctx.server, isTrustedProxy: deps.isTrustedProxy }),
      userAgent: (ctx.request.headers.get('user-agent') ?? '').slice(0, 512),
    };
  }

  async function handle(ctx: Ctx, run: () => Promise<Response>): Promise<Response> {
    try {
      return await run();
    } catch (err) {
      if (err instanceof BearerChallenge) {
        const headers: Record<string, string> = {};
        if (err.status === 401 || err.status === 403) headers['WWW-Authenticate'] = challengeHeader(err.challenge);
        if (err.status === 429 || err.status === 503) headers['Retry-After'] = '60';
        return json(err.body, err.status, headers);
      }
      if (err instanceof AuthError) {
        return json({ error: err.code === 'NOT_FOUND' ? 'not_found' : err.code === 'FORBIDDEN' ? 'forbidden' : 'invalid_request', error_description: err.message }, err.statusCode);
      }
      logger.error({ err, path: new URL(ctx.request.url).pathname }, '[AccountAPI] unexpected error');
      return json({ error: 'server_error', error_description: 'An unexpected error occurred.' }, 500);
    }
  }

  const c = (raw: unknown): Ctx => raw as Ctx;

  return new Elysia({ name: 'account-api' })
    .group(ACCOUNT_API_PREFIX, (app) => app
      .get('/me', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:profile.read');
        return json(await deps.service.me(caller.userId));
      }))
      .get('/sessions', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:sessions.read');
        return json({ sessions: await deps.service.sessions(caller) });
      }))
      .post('/sessions/revoke-others', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:sessions.revoke', { recentAuth: true });
        return json({ revoked: await deps.service.revokeOtherSessions(caller) });
      }))
      .delete('/sessions/:handle', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:sessions.revoke', { recentAuth: true });
        await deps.service.revokeSession(caller, params['handle']!);
        return json(null, 204);
      }))
      .get('/apps', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:apps.read');
        return json({ apps: await deps.service.apps(caller.userId) });
      }))
      .delete('/apps/:client_id', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:apps.revoke', { recentAuth: true });
        await deps.service.revokeApp(caller, params['client_id']!);
        return json(null, 204);
      }))
      .get('/security', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:security.read');
        return json(await deps.service.security(caller.userId));
      }))
      .get('/activity', ({ request, params, query, server }) => handle(c({ request, params, query, server }), async () => {
        const caller = await authorize(c({ request, params, query, server }), 'account:activity.read');
        const limit = Math.min(Math.max(Number(query['limit'] ?? 20) || 20, 1), 100);
        return json(await deps.service.activity(caller.userId, limit, query['cursor'] ?? null));
      })),
    );
}
