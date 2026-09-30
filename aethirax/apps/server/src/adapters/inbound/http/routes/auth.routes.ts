/**
 * LEGACY direct-auth routes (decision D12, deprecated): signup, login,
 * logout, logout-all, refresh, step-up, MFA verify, CSRF bootstrap.
 *
 * New integrations use the OIDC provider and the hosted UI instead. These
 * routes keep their contract; they now set the hosted SSO cookie as well as
 * the legacy shared-domain cookie.
 */
import Elysia from 'elysia';
import { randomBytes } from 'node:crypto';
import { signupSchema, loginSchema, stepUpSchema, mfaVerifySchema } from '../schemas/index.js';
import { successResponse } from '../middleware/error-handler.js';
import { requireAuth, type AuthContext } from '../middleware/session.middleware.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { SignupUseCase } from '../../../../application/use-cases/signup.use-case.js';
import type { LoginUseCase } from '../../../../application/use-cases/login.use-case.js';
import type { LogoutUseCase, LogoutAllUseCase } from '../../../../application/use-cases/session.use-cases.js';
import type { StepUpUseCase, VerifyMfaChallengeUseCase } from '../../../../application/use-cases/mfa.use-cases.js';
import type { SessionCookies } from '../../../../contexts/session/adapters/http/session-cookies.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';
import { PRE_AUTH_TOKEN_TTL_SECONDS } from '../../../../shared/constants.js';
import type { IBotProtection } from '../../../../contexts/platform/ports/bot-protection.port.js';
import { InvalidCredentialsError } from '../../../../shared/errors/index.js';

/**
 * Browser binding for the MFA step of the legacy password login: an
 * HttpOnly cookie holding a random secret, whose hash is stored with the
 * pre-auth token. Host-only, Path=/, SameSite=Strict.
 */
function mfaBindingCookieName(cookies: SessionCookies): string {
  return cookies.hostedSecure ? '__Host-aethirax_mfa_binding' : 'aethirax_mfa_binding';
}

function mfaBindingCookie(cookies: SessionCookies, value: string, maxAgeSeconds: number): string {
  return [
    `${mfaBindingCookieName(cookies)}=${value}`,
    'HttpOnly',
    cookies.hostedSecure ? 'Secure' : '',
    'SameSite=Strict',
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
  ].filter(Boolean).join('; ');
}

interface AuthRoutesDeps {
  signupUseCase: SignupUseCase;
  loginUseCase: LoginUseCase;
  logoutUseCase: LogoutUseCase;
  logoutAllUseCase: LogoutAllUseCase;
  stepUpUseCase: StepUpUseCase;
  verifyMfaChallengeUseCase: VerifyMfaChallengeUseCase;
  cookies: SessionCookies;
  isTrustedProxy: (ip: string) => boolean;
  /** §14.1: adaptive challenge; the token arrives in `X-Turnstile-Token`. */
  bot?: IBotProtection;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const getAuth = (ctx: unknown): AuthContext | null => ((ctx as any).auth as AuthContext | null) ?? null;

export function createAuthRoutes(deps: AuthRoutesDeps) {
  const { cookies } = deps;
  return new Elysia({ prefix: '' })
    .post('/signup', async (ctx) => {
      const { body, set, request, server } = ctx;
      const parsed = signupSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';
      await deps.bot?.guard('signup', { ip, account: parsed.email, token: request.headers.get('x-turnstile-token') });

      const result = await deps.signupUseCase.execute({
        email: parsed.email,
        password: parsed.password,
        firstName: parsed.first_name,
        lastName: parsed.last_name,
        rememberMe: parsed.remember_me,
        userAgent,
        ipAddress: ip,
      });

      await cookies.issue(set, result, { legacy: true });
      set.status = 201;
      return successResponse({ user: result.user });
    })

    .post('/login', async (ctx) => {
      const { body, set, request, server } = ctx;
      const parsed = loginSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';
      const browserBinding = randomBytes(32).toString('base64url');
      await deps.bot?.guard('login', { ip, account: parsed.email, token: request.headers.get('x-turnstile-token') });

      const result = await deps.loginUseCase.execute({
        email: parsed.email,
        password: parsed.password,
        rememberMe: parsed.remember_me,
        userAgent,
        ipAddress: ip,
        browserBinding,
        currentSessionSecret: getAuth(ctx)?.sessionSecret ?? null,
      }).catch(async (err: unknown) => {
        if (err instanceof InvalidCredentialsError) await deps.bot?.recordFailure('login', ip, parsed.email);
        throw err;
      });

      // MFA-enabled accounts don't get a session yet: the client completes
      // /mfa/verify with the pre-auth token FROM THIS BROWSER.
      if (result.mfaRequired) {
        appendSetCookie(set, mfaBindingCookie(cookies, browserBinding, PRE_AUTH_TOKEN_TTL_SECONDS));
        return successResponse({ mfaRequired: true, preAuthToken: result.preAuthToken });
      }

      await cookies.issue(set, result, { legacy: true });
      return successResponse({ mfaRequired: false, user: result.user });
    })

    .post('/logout', async (ctx) => {
      const { set, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      await deps.logoutUseCase.execute({
        sessionHandle: authCtx.sessionHandle,
        userId: authCtx.userId,
        ipAddress: resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy }),
        userAgent: request.headers.get('user-agent') ?? '',
      });
      cookies.clearAll(set);
      return successResponse(null);
    })

    .post('/logout-all', async (ctx) => {
      const { set, request, server } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const revokedCount = await deps.logoutAllUseCase.execute({
        sessionHandle: authCtx.sessionHandle,
        userId: authCtx.userId,
        ipAddress: resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy }),
        userAgent: request.headers.get('user-agent') ?? '',
      });
      cookies.clearAll(set);
      return successResponse({ revokedCount });
    })

    // Sliding refresh now happens on every validated request (bounded by the
    // session class's idle and absolute lifetimes); kept for compatibility.
    .post('/refresh', (ctx) => {
      requireAuth(getAuth(ctx));
      return successResponse({ message: 'Session refreshed' });
    })

    // Re-verifies the password (and a second factor when MFA is on) and
    // records the step-up on the CURRENT session (no rotation).
    .post('/step-up', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const parsed = stepUpSchema.parse(body);
      await deps.stepUpUseCase.execute({
        userId: authCtx.userId,
        sessionHandle: authCtx.sessionHandle,
        password: parsed.password,
        ...(parsed.mfa_code !== undefined && { mfaCode: parsed.mfa_code }),
        ipAddress: resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy }),
        userAgent: request.headers.get('user-agent') ?? '',
      });
      return successResponse({ message: 'Step-up verification successful.' });
    })

    // Completes an MFA login using the pre-auth token issued by /login.
    .post('/mfa/verify', async (ctx) => {
      const { body, set, request, server, cookie } = ctx;
      const parsed = mfaVerifySchema.parse(body);
      const bindingValue = cookie[mfaBindingCookieName(cookies)]?.value;

      const result = await deps.verifyMfaChallengeUseCase.execute({
        preAuthToken: parsed.pre_auth_token,
        code: parsed.code,
        rememberMe: parsed.remember_me,
        ipAddress: resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy }),
        userAgent: request.headers.get('user-agent') ?? '',
        ...(typeof bindingValue === 'string' && bindingValue && { browserBinding: bindingValue }),
        currentSessionSecret: getAuth(ctx)?.sessionSecret ?? null,
      });
      appendSetCookie(set, mfaBindingCookie(cookies, '', 0));
      await cookies.issue(set, result, { legacy: true });
      return successResponse({ userId: result.userId, email: result.email });
    })

    // CSRF bootstrap: sets the CSRF cookie AND returns the same token, for
    // clients that cannot read the cookie. Safe: mutations still require
    // header === cookie AND a valid session-bound signature.
    .get('/csrf', (ctx) => {
      const auth = getAuth(ctx);
      const csrfToken = cookies.issueCsrf(ctx.set as { headers: Record<string, unknown> }, auth?.sessionHandle ?? null);
      return successResponse({ csrfToken });
    });
}
