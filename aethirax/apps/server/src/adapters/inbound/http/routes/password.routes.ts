/**
 * Password reset and change routes
 */
import Elysia from 'elysia';
import { z } from 'zod';
import {
  passwordResetRequestSchema,
  passwordResetConfirmSchema,
  changePasswordSchema,
} from '../schemas/index.js';
import { successResponse } from '../middleware/error-handler.js';
import { requireAuth, setSessionCookie, type CookieSameSite } from '../middleware/session.middleware.js';
import { setCsrfCookie } from '../middleware/csrf.middleware.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { RequestPasswordResetUseCase, ConfirmPasswordResetUseCase, ChangePasswordUseCase } from '../../../../application/use-cases/password.use-cases.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';

interface PasswordRoutesDeps {
  requestPasswordReset: RequestPasswordResetUseCase;
  confirmPasswordReset: ConfirmPasswordResetUseCase;
  changePassword: ChangePasswordUseCase;
  isTrustedProxy: (ip: string) => boolean;
  cookieName: string;
  cookieSecret: KeyLike;
  cookieDomain: string;
  cookieSameSite: CookieSameSite;
  csrfSigningKey: KeyLike;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const getAuth = (ctx: any) => (ctx as { auth: ReturnType<typeof requireAuth> | null }).auth;

export function createPasswordRoutes(deps: PasswordRoutesDeps) {
  return new Elysia({ prefix: '' })
    .post('/password-reset/request', async (ctx) => {
      const { body, request, server } = ctx;
      const parsed = passwordResetRequestSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.requestPasswordReset.execute({
        email: parsed.email,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'If an account exists with this email, a reset code has been sent.' });
    })

    .post('/password-reset/confirm', async (ctx) => {
      const { body, request, server } = ctx;
      const parsed = passwordResetConfirmSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.confirmPasswordReset.execute({
        email: parsed.email,
        otp: parsed.otp,
        newPassword: parsed.new_password,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Password reset successfully. Please log in with your new password.' });
    })

    .post('/password-reset/change', async (ctx) => {
      const { body, request, server, set } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const parsed = changePasswordSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const result = await deps.changePassword.execute({
        userId: authCtx.userId,
        currentSessionId: authCtx.sessionId,
        currentPassword: parsed.current_password,
        newPassword: parsed.new_password,
        ipAddress: ip,
        userAgent,
        revokeAllSessions: true,
      });

      const secure = process.env['NODE_ENV'] !== 'development';
      await setSessionCookie({
        set: set as { headers: Record<string, string> },
        cookieName: deps.cookieName,
        sessionId: result.sessionId,
        cookieSecret: deps.cookieSecret,
        ttlSeconds: result.ttlSeconds,
        domain: deps.cookieDomain,
        secure,
        sameSite: deps.cookieSameSite,
      });
      setCsrfCookie({
        set: set as { headers: Record<string, unknown> },
        sessionId: result.sessionId,
        csrfSigningKey: deps.csrfSigningKey,
        secure,
        ttlSeconds: result.ttlSeconds,
        domain: deps.cookieDomain,
        sameSite: deps.cookieSameSite,
      });

      return successResponse({ message: 'Password changed successfully. Other sessions have been logged out.' });
    })
    .post('/password/set', async (ctx) => {
      const { request, server, set } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const body = z.object({ new_password: z.string() }).parse(ctx.body);
      const result = await deps.changePassword.setInitialPassword({
        userId: authCtx.userId,
        newPassword: body.new_password,
        ipAddress: resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy }),
        userAgent: request.headers.get('user-agent') ?? '',
      });
      const secure = process.env['NODE_ENV'] !== 'development';
      await setSessionCookie({ set: set as { headers: Record<string, string> }, cookieName: deps.cookieName, sessionId: result.sessionId, cookieSecret: deps.cookieSecret, ttlSeconds: result.ttlSeconds, domain: deps.cookieDomain, secure, sameSite: deps.cookieSameSite });
      setCsrfCookie({ set: set as { headers: Record<string, unknown> }, sessionId: result.sessionId, csrfSigningKey: deps.csrfSigningKey, secure, ttlSeconds: result.ttlSeconds, domain: deps.cookieDomain, sameSite: deps.cookieSameSite });
      return successResponse({ message: 'Local password configured. Other sessions have been logged out.' });
    });
}
