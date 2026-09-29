/**
 * OAuth 2.0 routes: authorize, callback (login), explicit link, and OAuth
 * step-up for users whose primary credential is a linked provider.
 */
import Elysia from 'elysia';
import { z } from 'zod';
import { oauthCallbackSchema, oauthProviderSchema } from '../schemas/index.js';
import { setSessionCookie, requireAuth, type CookieSameSite } from '../middleware/session.middleware.js';
import { setCsrfCookie } from '../middleware/csrf.middleware.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { successResponse } from '../middleware/error-handler.js';
import { AuthError } from '../../../../shared/errors/index.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { OAuthAuthorizeUseCase, OAuthCallbackUseCase } from '../../../../application/use-cases/oauth.use-cases.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';
import type { VerifyMfaChallengeUseCase } from '../../../../application/use-cases/mfa.use-cases.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';

interface OAuthRoutesDeps {
  oauthAuthorize: OAuthAuthorizeUseCase;
  oauthCallback: OAuthCallbackUseCase;
  verifyMfaChallenge: VerifyMfaChallengeUseCase;
  frontendAfterOAuthUrl: string;
  allowedFrontendCallbackUrls: string[];
  cookieName: string;
  cookieSecret: KeyLike;
  cookieDomain: string;
  cookieSameSite: CookieSameSite;
  csrfSigningKey: KeyLike;
  sessionTtlDays: number;
  rememberMeTtlDays: number;
  isTrustedProxy: (ip: string) => boolean;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const getAuth = (ctx: any) => (ctx as { auth: ReturnType<typeof requireAuth> | null }).auth;

type RedirectSet = { status?: number | string; headers: Record<string, unknown> };

function redirect(set: RedirectSet, url: string): null {
  set.status = 302;
  set.headers['Location'] = url;
  return null;
}

function allowedReturnTo(candidate: unknown, deps: OAuthRoutesDeps): string {
  if (typeof candidate !== 'string' || !candidate) return deps.frontendAfterOAuthUrl;
  return deps.allowedFrontendCallbackUrls.includes(candidate) ? candidate : deps.frontendAfterOAuthUrl;
}

export function createOAuthRoutes(deps: OAuthRoutesDeps) {
  return new Elysia({ prefix: '/oauth' })
    .post('/mfa/verify', async (ctx) => {
      const parsed = z.object({ code: z.string().trim().min(6).max(64), remember_me: z.boolean().optional() }).parse(ctx.body);
      const token = ctx.cookie['oauth_pre_auth']?.value;
      if (typeof token !== 'string' || !token) throw new AuthError('OAuth sign-in challenge expired.', 'UNAUTHORIZED', 401);
      const result = await deps.verifyMfaChallenge.execute({
        preAuthToken: token,
        code: parsed.code,
        ...(parsed.remember_me !== undefined && { rememberMe: parsed.remember_me }),
        ipAddress: resolveClientIp({ request: ctx.request, server: ctx.server, isTrustedProxy: deps.isTrustedProxy }),
        userAgent: ctx.request.headers.get('user-agent') ?? '',
      });
      const ttlSeconds = (parsed.remember_me ? deps.rememberMeTtlDays : deps.sessionTtlDays) * 24 * 60 * 60;
      await setSessionCookie({
        set: ctx.set as { headers: Record<string, string> }, cookieName: deps.cookieName,
        sessionId: result.sessionId, cookieSecret: deps.cookieSecret, ttlSeconds,
        domain: deps.cookieDomain, secure: process.env['NODE_ENV'] !== 'development', sameSite: deps.cookieSameSite,
      });
      setCsrfCookie({
        set: ctx.set as { headers: Record<string, unknown> }, sessionId: result.sessionId,
        csrfSigningKey: deps.csrfSigningKey, secure: process.env['NODE_ENV'] !== 'development', ttlSeconds,
        domain: deps.cookieDomain, sameSite: deps.cookieSameSite,
      });
      appendSetCookie(ctx.set, `oauth_pre_auth=; HttpOnly; Max-Age=0; Path=/api/v1/auth/oauth; SameSite=Lax${process.env['NODE_ENV'] !== 'development' ? '; Secure' : ''}${deps.cookieDomain ? `; Domain=${deps.cookieDomain}` : ''}`);
      return successResponse({ userId: result.userId, email: result.email });
    })
    .get('/:provider/authorize', async ({ params, query, set }) => {
      const provider = oauthProviderSchema.parse(params.provider);

      const returnTo = allowedReturnTo((query as Record<string, unknown>)['return_to'], deps);
      const { authUrl } = await deps.oauthAuthorize.execute({ provider, redirectMetadata: { returnTo } });

      // Redirect to the provider's auth page
      return redirect(set as RedirectSet, authUrl);
    })

    // Priority 12: explicit, authenticated, step-up-gated linking. Returns
    // the provider's auth URL as JSON — the frontend navigates the browser
    // there itself, since this is a POST (state-changing, CSRF-checked).
    .post('/:provider/link', async (ctx) => {
      const { params } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const provider = oauthProviderSchema.parse(params.provider);

      const returnTo = allowedReturnTo((ctx.body as Record<string, unknown> | null)?.['return_to'], deps);
      const { authUrl } = await deps.oauthAuthorize.execute({ provider, linkUserId: authCtx.userId, redirectMetadata: { returnTo } });

      return successResponse({ authUrl });
    })

    // OAuth step-up: authenticated but not already step-up-gated. The
    // callback verifies the provider_user_id belongs to this same user before
    // marking the current session as fresh.
    .post('/:provider/step-up', async (ctx) => {
      const { params } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const provider = oauthProviderSchema.parse(params.provider);

      const returnTo = allowedReturnTo((ctx.body as Record<string, unknown> | null)?.['return_to'], deps);
      const { authUrl } = await deps.oauthAuthorize.execute({ provider, stepUpUserId: authCtx.userId, redirectMetadata: { returnTo } });

      return successResponse({ authUrl });
    })

    .get('/:provider/callback', async (ctx) => {
      const { params, query, request, set, server } = ctx;
      const redirectSet = set as RedirectSet;
      // Validate provider
      let provider: 'google' | 'github';
      try {
        provider = oauthProviderSchema.parse(params.provider);
      } catch {
        return redirect(redirectSet, `${deps.frontendAfterOAuthUrl}?error=unsupported_provider`);
      }

      // Handle OAuth errors from provider
      if (query.error) {
        const error = encodeURIComponent(query.error as string);
        return redirect(redirectSet, `${deps.frontendAfterOAuthUrl}?error=${error}`);
      }

      let parsed: { code: string; state: string };
      try {
        parsed = oauthCallbackSchema.parse(query) as { code: string; state: string };
      } catch {
        return redirect(redirectSet, `${deps.frontendAfterOAuthUrl}?error=invalid_callback`);
      }

      try {
        const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
        const userAgent = request.headers.get('user-agent') ?? '';
        const auth = getAuth(ctx);

        const result = await deps.oauthCallback.execute({
          provider,
          code: parsed.code,
          state: parsed.state,
          userAgent,
          ipAddress: ip,
          ...(auth?.userId !== undefined && { currentUserId: auth.userId }),
          ...(auth?.sessionId !== undefined && { currentSessionId: auth.sessionId }),
        });

        const frontendUrl = result.returnTo ?? deps.frontendAfterOAuthUrl;
        if (result.stepUp) {
          return redirect(redirectSet, `${frontendUrl}?step_up=true`);
        }

        if ('mfaRequired' in result && result.mfaRequired) {
          appendSetCookie(set, `oauth_pre_auth=${encodeURIComponent(result.preAuthToken)}; HttpOnly; Max-Age=300; Path=/api/v1/auth/oauth; SameSite=Lax${process.env['NODE_ENV'] !== 'development' ? '; Secure' : ''}${deps.cookieDomain ? `; Domain=${deps.cookieDomain}` : ''}`);
          return redirect(redirectSet, `${frontendUrl}?mfa_required=true`);
        }

        // Link flow: no session to set — the user was already logged in.
        if (result.linked || !result.sessionId) {
          return redirect(redirectSet, `${frontendUrl}?linked=true`);
        }

        const ttlSeconds = deps.sessionTtlDays * 24 * 60 * 60;

        await setSessionCookie({
          set: set as { headers: Record<string, string> },
          cookieName: deps.cookieName,
          sessionId: result.sessionId,
          cookieSecret: deps.cookieSecret,
          ttlSeconds,
          domain: deps.cookieDomain,
          secure: process.env['NODE_ENV'] !== 'development',
          sameSite: deps.cookieSameSite,
        });
        // Rotate the CSRF token to bind it to the newly created session
        // (Priority 9). This is the GET callback exempted from CSRF
        // verification itself (protected by the one-time `state` instead),
        // but it still must issue a token bound to the new session.
        setCsrfCookie({
          set: set as { headers: Record<string, unknown> },
          sessionId: result.sessionId,
          csrfSigningKey: deps.csrfSigningKey,
          secure: process.env['NODE_ENV'] !== 'development',
          ttlSeconds,
          domain: deps.cookieDomain,
          sameSite: deps.cookieSameSite,
        });

        const redirectUrl = result.isNewUser
          ? `${frontendUrl}?new_user=true`
          : frontendUrl;

        return redirect(redirectSet, redirectUrl);
      } catch (err) {
        const errorCode = err instanceof AuthError ? err.code : 'oauth_error';
        return redirect(redirectSet, `${deps.frontendAfterOAuthUrl}?error=${encodeURIComponent(errorCode)}`);
      }
    });
}
