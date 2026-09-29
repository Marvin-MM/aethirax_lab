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
import { requireAuth } from '../middleware/session.middleware.js';
import type { SessionCookies } from '../../../../contexts/session/adapters/http/session-cookies.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { RequestPasswordResetUseCase, ConfirmPasswordResetUseCase, ChangePasswordUseCase } from '../../../../application/use-cases/password.use-cases.js';

interface PasswordRoutesDeps {
  requestPasswordReset: RequestPasswordResetUseCase;
  confirmPasswordReset: ConfirmPasswordResetUseCase;
  changePassword: ChangePasswordUseCase;
  isTrustedProxy: (ip: string) => boolean;
  cookies: SessionCookies;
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
        currentSessionHandle: authCtx.sessionHandle,
        currentPassword: parsed.current_password,
        newPassword: parsed.new_password,
        ipAddress: ip,
        userAgent,
      });
      await deps.cookies.issue(set, result, { legacy: true });

      return successResponse({ message: 'Password changed successfully. Other sessions have been logged out.' });
    })
    .post('/password/set', async (ctx) => {
      const { request, server, set } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const body = z.object({ new_password: z.string() }).parse(ctx.body);
      const result = await deps.changePassword.setInitialPassword({
        userId: authCtx.userId,
        currentSessionHandle: authCtx.sessionHandle,
        newPassword: body.new_password,
        ipAddress: resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy }),
        userAgent: request.headers.get('user-agent') ?? '',
      });
      await deps.cookies.issue(set, result, { legacy: true });
      return successResponse({ message: 'Local password configured. Other sessions have been logged out.' });
    });
}
