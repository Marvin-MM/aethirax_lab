/**
 * OAuth 2.0 routes: authorize, callback (login), explicit link, and OAuth
 * step-up for users whose primary credential is a linked provider.
 */
import Elysia from 'elysia';
import { z } from 'zod';
import { oauthCallbackSchema, oauthProviderSchema } from '../schemas/index.js';
import { requireAuth } from '../middleware/session.middleware.js';
import type { SessionCookies } from '../../../../contexts/session/adapters/http/session-cookies.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { successResponse } from '../middleware/error-handler.js';
import { AuthError } from '../../../../shared/errors/index.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { OAuthAuthorizeUseCase, OAuthCallbackUseCase, OAuthInteractionResult } from '../../../../application/use-cases/oauth.use-cases.js';
import { parseCookieHeader } from '../../../../shared/http/cookies.js';
import type { InteractionService } from '../../../../contexts/oidc/application/interaction.service.js';
import type { SignInFlow } from '../../../../contexts/oidc/application/sign-in-flow.js';
import type { VerifyMfaChallengeUseCase } from '../../../../application/use-cases/mfa.use-cases.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';

interface OAuthRoutesDeps {
  oauthAuthorize: OAuthAuthorizeUseCase;
  oauthCallback: OAuthCallbackUseCase;
  verifyMfaChallenge: VerifyMfaChallengeUseCase;
  frontendAfterOAuthUrl: string;
  allowedFrontendCallbackUrls: string[];
  cookies: SessionCookies;
  /** Legacy shared cookie domain for the short-lived social pre-auth cookie. */
  legacyCookieDomain: string;
  isTrustedProxy: (ip: string) => boolean;
  /** Hosted sign-in (§6.6): social identities resolved inside interactions. */
  hosted: {
    publicOrigin: string;
    interactions: InteractionService;
    signIn: SignInFlow;
    /** False while the legacy direct-auth API is off or switched off. */
    legacyFlowsAllowed: () => Promise<boolean>;
  };
}

/** Where the browser goes after a hosted social callback, with the session cookie when sign-in completed. */
async function resumeInteraction(
  deps: OAuthRoutesDeps,
  set: RedirectSet,
  request: Request,
  result: OAuthInteractionResult,
  meta: { ipAddress: string; userAgent: string; currentSessionSecret: string | null },
): Promise<string> {
  const { publicOrigin, interactions, signIn } = deps.hosted;
  const resume = `${publicOrigin}/login?interaction=${encodeURIComponent(result.interactionId)}`;
  let state;
  try {
    state = await interactions.load(result.interactionId, parseCookieHeader(request.headers.get('cookie'))[deps.cookies.interactionCookieName]);
  } catch {
    return `${publicOrigin}/error?error=INTERACTION_NOT_FOUND`;
  }
  try {
    const outcome = await signIn.federatedLogin(state, result.provider, result.profile, meta);
    if (outcome.kind === 'complete') await deps.cookies.issue(set as { headers: Record<string, unknown> }, outcome.session, { legacy: false });
    if (outcome.step.type === 'redirect') {
      appendSetCookie(set as { headers: Record<string, unknown> }, deps.cookies.hostedCookie(deps.cookies.interactionCookieName, '', { httpOnly: true, maxAge: 0 }));
      return outcome.step.location;
    }
    return resume;
  } catch (err) {
    const code = err instanceof AuthError ? err.code : 'OAUTH_ERROR';
    return `${resume}&error=${encodeURIComponent(code)}`;
  }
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
        currentSessionSecret: getAuth(ctx)?.sessionSecret ?? null,
      });
      await deps.cookies.issue(ctx.set as { headers: Record<string, unknown> }, result, { legacy: true });
      appendSetCookie(ctx.set, `oauth_pre_auth=; HttpOnly; Max-Age=0; Path=/api/v1/auth/oauth; SameSite=Lax${process.env['NODE_ENV'] !== 'development' ? '; Secure' : ''}${deps.legacyCookieDomain ? `; Domain=${deps.legacyCookieDomain}` : ''}`);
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
        const { interactionId } = typeof query.state === 'string' && query.state
          ? await deps.oauthCallback.abandon(provider, query.state)
          : { interactionId: null };
        if (interactionId) {
          return redirect(redirectSet, `${deps.hosted.publicOrigin}/login?interaction=${encodeURIComponent(interactionId)}&error=OAUTH_CANCELLED`);
        }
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
          ...(auth?.sessionHandle !== undefined && { currentSessionHandle: auth.sessionHandle }),
          currentSessionSecret: auth?.sessionSecret ?? null,
          legacyFlowsAllowed: await deps.hosted.legacyFlowsAllowed(),
        });

        if ('kind' in result) {
          return redirect(redirectSet, await resumeInteraction(deps, redirectSet, request, result, {
            ipAddress: ip,
            userAgent: userAgent.slice(0, 512),
            currentSessionSecret: auth?.sessionSecret ?? null,
          }));
        }

        const frontendUrl = result.returnTo ?? deps.frontendAfterOAuthUrl;
        if (result.stepUp) {
          return redirect(redirectSet, `${frontendUrl}?step_up=true`);
        }

        if ('mfaRequired' in result && result.mfaRequired) {
          appendSetCookie(set, `oauth_pre_auth=${encodeURIComponent(result.preAuthToken)}; HttpOnly; Max-Age=300; Path=/api/v1/auth/oauth; SameSite=Lax${process.env['NODE_ENV'] !== 'development' ? '; Secure' : ''}${deps.legacyCookieDomain ? `; Domain=${deps.legacyCookieDomain}` : ''}`);
          return redirect(redirectSet, `${frontendUrl}?mfa_required=true`);
        }

        // Link flow: no session to set — the user was already logged in.
        if (result.linked || !result.sessionSecret) {
          return redirect(redirectSet, `${frontendUrl}?linked=true`);
        }

        // New session + CSRF token bound to it (this GET callback is itself
        // protected by the one-time `state`).
        await deps.cookies.issue(set as { headers: Record<string, unknown> }, {
          sessionSecret: result.sessionSecret,
          sessionHandle: result.sessionHandle,
          sessionClass: 'standard',
        }, { legacy: true });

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
