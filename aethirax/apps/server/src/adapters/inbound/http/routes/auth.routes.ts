/**
 * Auth routes: signup, login, logout, logout-all, refresh
 * Using explicit any typing for ctx to avoid Elysia context inference issues
 * when routes are defined outside the main Elysia instance.
 */
import Elysia from 'elysia';
import { randomBytes } from 'node:crypto';
import { signupSchema, loginSchema, stepUpSchema, mfaVerifySchema } from '../schemas/index.js';
import { successResponse } from '../middleware/error-handler.js';
import { setSessionCookie, clearSessionCookie, requireAuth, type AuthContext, type CookieSameSite } from '../middleware/session.middleware.js';
import { setCsrfCookie } from '../middleware/csrf.middleware.js';
import { CSRF_ANONYMOUS_BINDING } from '../../../../shared/crypto/csrf-signer.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { SignupUseCase } from '../../../../application/use-cases/signup.use-case.js';
import type { LoginUseCase } from '../../../../application/use-cases/login.use-case.js';
import type {
  LogoutUseCase,
  LogoutAllUseCase,
  RefreshSessionUseCase,
} from '../../../../application/use-cases/session.use-cases.js';
import type { StepUpUseCase, VerifyMfaChallengeUseCase } from '../../../../application/use-cases/mfa.use-cases.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';
import { effectiveCookieName } from '../middleware/session.middleware.js';
import { PRE_AUTH_TOKEN_TTL_SECONDS } from '../../../../shared/constants.js';

/**
 * Browser binding for the MFA step of the legacy password login: an
 * HttpOnly cookie holding a random secret, whose hash is stored with the
 * pre-auth token. Host-only, Path=/, SameSite=Strict (only ever sent back to
 * this API by the same site).
 */
const MFA_BINDING_COOKIE_BASE = 'aethirax_mfa_binding';

function mfaBindingCookieName(secure: boolean): string {
  return effectiveCookieName(MFA_BINDING_COOKIE_BASE, secure);
}

function mfaBindingCookie(secure: boolean, value: string, maxAgeSeconds: number): string {
  return [
    `${mfaBindingCookieName(secure)}=${value}`,
    'HttpOnly',
    secure ? 'Secure' : '',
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
  refreshSessionUseCase: RefreshSessionUseCase;
  stepUpUseCase: StepUpUseCase;
  verifyMfaChallengeUseCase: VerifyMfaChallengeUseCase;
  cookieName: string;
  cookieSecret: KeyLike;
  cookieDomain: string;
  cookieSameSite: CookieSameSite;
  csrfSigningKey: KeyLike;
  sessionTtlDays: number;
  rememberMeTtlDays: number;
  isTrustedProxy: (ip: string) => boolean;
}

export function createAuthRoutes(deps: AuthRoutesDeps) {
  return new Elysia({ prefix: '' })
    .post('/signup', async (ctx) => {
      const { body, set, request, server } = ctx as typeof ctx & { requestId: string };
      const parsed = signupSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const result = await deps.signupUseCase.execute({
        email: parsed.email,
        password: parsed.password,
        firstName: parsed.first_name,
        lastName: parsed.last_name,
        rememberMe: parsed.remember_me,
        userAgent,
        ipAddress: ip,
      });

      const ttlSeconds = (parsed.remember_me ? deps.rememberMeTtlDays : deps.sessionTtlDays) * 24 * 60 * 60;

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
      // (Priority 9 — must track session rotation, not stay anonymous).
      setCsrfCookie({
        set: set as { headers: Record<string, unknown> },
        sessionId: result.sessionId,
        csrfSigningKey: deps.csrfSigningKey,
        secure: process.env['NODE_ENV'] !== 'development',
        ttlSeconds,
        domain: deps.cookieDomain,
        sameSite: deps.cookieSameSite,
      });

      set.status = 201;
      return successResponse({ user: result.user });
    })

    .post('/login', async (ctx) => {
      const { body, set, request, server } = ctx as typeof ctx & { requestId: string };
      const parsed = loginSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';
      const browserBinding = randomBytes(32).toString('base64url');

      const result = await deps.loginUseCase.execute({
        email: parsed.email,
        password: parsed.password,
        rememberMe: parsed.remember_me,
        userAgent,
        ipAddress: ip,
        browserBinding,
      });

      // MFA-enabled accounts don't get a session yet: the client completes
      // /mfa/verify with the pre-auth token FROM THIS BROWSER (the binding
      // cookie set here must accompany the token).
      if (result.mfaRequired) {
        appendSetCookie(set, mfaBindingCookie(process.env['NODE_ENV'] !== 'development', browserBinding, PRE_AUTH_TOKEN_TTL_SECONDS));
        return successResponse({ mfaRequired: true, preAuthToken: result.preAuthToken });
      }

      const ttlSeconds = (parsed.remember_me ? deps.rememberMeTtlDays : deps.sessionTtlDays) * 24 * 60 * 60;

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
      setCsrfCookie({
        set: set as { headers: Record<string, unknown> },
        sessionId: result.sessionId,
        csrfSigningKey: deps.csrfSigningKey,
        secure: process.env['NODE_ENV'] !== 'development',
        ttlSeconds,
        domain: deps.cookieDomain,
        sameSite: deps.cookieSameSite,
      });

      return successResponse({ mfaRequired: false, user: result.user });
    })

    .post('/logout', async (ctx) => {
      const { set, request, server } = ctx;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const auth = (ctx as any).auth;
      const authCtx = requireAuth(auth);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.logoutUseCase.execute({
        sessionId: authCtx.sessionId,
        userId: authCtx.userId,
        ipAddress: ip,
        userAgent,
      });

      clearSessionCookie({
        set: set as { headers: Record<string, string> },
        cookieName: deps.cookieName,
        domain: deps.cookieDomain,
        secure: process.env['NODE_ENV'] !== 'development',
        sameSite: deps.cookieSameSite,
      });
      return successResponse(null);
    })

    .post('/logout-all', async (ctx) => {
      const { set, request, server } = ctx;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const auth = (ctx as any).auth;
      const authCtx = requireStepUp(requireAuth(auth));
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const revokedCount = await deps.logoutAllUseCase.execute({
        sessionId: authCtx.sessionId,
        userId: authCtx.userId,
        ipAddress: ip,
        userAgent,
      });

      clearSessionCookie({
        set: set as { headers: Record<string, string> },
        cookieName: deps.cookieName,
        domain: deps.cookieDomain,
        secure: process.env['NODE_ENV'] !== 'development',
        sameSite: deps.cookieSameSite,
      });
      return successResponse({ revokedCount });
    })

    .post('/refresh', async (ctx) => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const auth = (ctx as any).auth;
      const authCtx = requireAuth(auth);
      await deps.refreshSessionUseCase.execute({
        sessionId: authCtx.sessionId,
        newTtlSeconds: deps.sessionTtlDays * 24 * 60 * 60,
      });
      return successResponse({ message: 'Session refreshed' });
    })

    // Priority 11: refreshes lastStepUpAt on the CURRENT session (no
    // rotation — step-up is a freshness signal, not a new identity event).
    // Re-verifies the password (and MFA code, if enabled) right here.
    .post('/step-up', async (ctx) => {
      const { body, request, server } = ctx;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const auth = (ctx as any).auth;
      const authCtx = requireAuth(auth);
      const parsed = stepUpSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.stepUpUseCase.execute({
        userId: authCtx.userId,
        sessionId: authCtx.sessionId,
        password: parsed.password,
        ...(parsed.mfa_code !== undefined && { mfaCode: parsed.mfa_code }),
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Step-up verification successful.' });
    })

    // Priority 11: completes an MFA login using the pre-auth token issued
    // by /login. No session exists yet — this route is intentionally NOT
    // behind requireAuth.
    .post('/mfa/verify', async (ctx) => {
      const { body, set, request, server, cookie } = ctx;
      const parsed = mfaVerifySchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';
      const secure = process.env['NODE_ENV'] !== 'development';
      const bindingValue = cookie[mfaBindingCookieName(secure)]?.value;

      const result = await deps.verifyMfaChallengeUseCase.execute({
        preAuthToken: parsed.pre_auth_token,
        code: parsed.code,
        rememberMe: parsed.remember_me,
        ipAddress: ip,
        userAgent,
        ...(typeof bindingValue === 'string' && bindingValue && { browserBinding: bindingValue }),
      });
      appendSetCookie(set, mfaBindingCookie(secure, '', 0));

      const ttlSeconds = (parsed.remember_me ? deps.rememberMeTtlDays : deps.sessionTtlDays) * 24 * 60 * 60;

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
      setCsrfCookie({
        set: set as { headers: Record<string, unknown> },
        sessionId: result.sessionId,
        csrfSigningKey: deps.csrfSigningKey,
        secure: process.env['NODE_ENV'] !== 'development',
        ttlSeconds,
        domain: deps.cookieDomain,
        sameSite: deps.cookieSameSite,
      });

      return successResponse({ userId: result.userId, email: result.email });
    })

    // CSRF bootstrap. Sets the CSRF cookie AND returns the same token in
    // the body, for clients that cannot read the cookie via document.cookie
    // (an SPA on a different origin, or a first visit before any cookie
    // exists). Returning the token is safe: the middleware still requires
    // header === cookie AND a valid session-bound signature on every
    // mutation, so the body token alone is never sufficient — and browsers
    // only let CORS-allowlisted origins read this response.
    .get('/csrf', (ctx) => {
      const { set } = ctx;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const auth = (ctx as any).auth as AuthContext | null;
      const boundTo = auth?.sessionId ?? CSRF_ANONYMOUS_BINDING;
      const ttlSeconds = auth ? deps.sessionTtlDays * 24 * 60 * 60 : 3600;

      const csrfToken = setCsrfCookie({
        set: set as { headers: Record<string, unknown> },
        sessionId: boundTo,
        csrfSigningKey: deps.csrfSigningKey,
        secure: process.env['NODE_ENV'] !== 'development',
        ttlSeconds,
        domain: deps.cookieDomain,
        sameSite: deps.cookieSameSite,
      });

      return successResponse({ csrfToken });
    });
}
