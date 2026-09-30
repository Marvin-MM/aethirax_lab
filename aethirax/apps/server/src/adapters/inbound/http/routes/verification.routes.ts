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
import { idempotent, requestHash } from '../../../../contexts/platform/application/idempotent.js';
import type { IIdempotencyStore } from '../../../../contexts/platform/ports/idempotency.port.js';
import type { IBotProtection } from '../../../../contexts/platform/ports/bot-protection.port.js';

interface VerificationRoutesDeps {
  sendEmailVerification: SendEmailVerificationUseCase;
  confirmEmailVerification: ConfirmEmailVerificationUseCase;
  sendPhoneVerification: SendPhoneVerificationUseCase;
  confirmPhoneVerification: ConfirmPhoneVerificationUseCase;
  isTrustedProxy: (ip: string) => boolean;
  /** §14.3: `Idempotency-Key` honoured on OTP sends. */
  idempotency?: IIdempotencyStore;
  /** §14.1: adaptive challenge on OTP resends; token in `X-Turnstile-Token`. */
  bot?: IBotProtection;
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

      await deps.bot?.guard('otp_resend', { ip, account: authCtx.email, token: request.headers.get('x-turnstile-token') });
      const run = async () => {
        await deps.sendEmailVerification.execute({ userId: authCtx.userId, email: authCtx.email, ipAddress: ip, userAgent });
        return { status: 200, body: successResponse({ message: 'Verification email sent. Check your inbox.' }) };
      };
      const key = request.headers.get('idempotency-key');
      const result = deps.idempotency
        ? await idempotent(deps.idempotency, { scope: `http:verify-email-send:${authCtx.userId}`, key, hash: requestHash({}) }, run)
        : await run();
      return result.body;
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

      const run = async () => {
        await deps.sendPhoneVerification.execute({
          userId: authCtx.userId,
          ...(parsed.phone_number !== undefined && { phoneNumber: parsed.phone_number }),
          ipAddress: ip,
          userAgent,
        });
        return { status: 200, body: successResponse({ message: 'Verification SMS sent to your phone number.' }) };
      };
      const key = request.headers.get('idempotency-key');
      const result = deps.idempotency
        ? await idempotent(deps.idempotency, { scope: `http:verify-phone-send:${authCtx.userId}`, key, hash: requestHash(parsed) }, run)
        : await run();
      return result.body;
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
