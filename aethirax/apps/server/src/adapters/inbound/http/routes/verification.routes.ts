/**
 * Email & phone verification routes
 */
import Elysia from 'elysia';
import { otpConfirmSchema, sendPhoneVerificationSchema } from '../schemas/index.js';
import { successResponse } from '../middleware/error-handler.js';
import { requireAuth } from '../middleware/session.middleware.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { SendEmailVerificationUseCase, ConfirmEmailVerificationUseCase } from '../../../../application/use-cases/email-verification.use-cases.js';
import type { SendPhoneVerificationUseCase, ConfirmPhoneVerificationUseCase } from '../../../../application/use-cases/phone-verification.use-cases.js';

interface VerificationRoutesDeps {
  sendEmailVerification: SendEmailVerificationUseCase;
  confirmEmailVerification: ConfirmEmailVerificationUseCase;
  sendPhoneVerification: SendPhoneVerificationUseCase;
  confirmPhoneVerification: ConfirmPhoneVerificationUseCase;
  isTrustedProxy: (ip: string) => boolean;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const getAuth = (ctx: any) => (ctx as { auth: ReturnType<typeof requireAuth> | null }).auth;

export function createVerificationRoutes(deps: VerificationRoutesDeps) {
  return new Elysia({ prefix: '' })
    .post('/verify-email/send', async (ctx) => {
      const { request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.sendEmailVerification.execute({
        userId: authCtx.userId,
        email: authCtx.email,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Verification email sent. Check your inbox.' });
    })

    .post('/verify-email/confirm', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const parsed = otpConfirmSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.confirmEmailVerification.execute({
        userId: authCtx.userId,
        otp: parsed.otp,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Email verified successfully.' });
    })

    .post('/verify-phone/send', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const parsed = sendPhoneVerificationSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.sendPhoneVerification.execute({
        userId: authCtx.userId,
        ...(parsed.phone_number !== undefined && { phoneNumber: parsed.phone_number }),
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Verification SMS sent to your phone number.' });
    })

    .post('/verify-phone/confirm', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const parsed = otpConfirmSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.confirmPhoneVerification.execute({
        userId: authCtx.userId,
        otp: parsed.otp,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Phone number verified successfully.' });
    });
}
