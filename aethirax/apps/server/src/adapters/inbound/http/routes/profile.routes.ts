/**
 * Profile routes: get, update, phone update, email update
 * Session routes: list, revoke specific
 */
import Elysia from 'elysia';
import { updateProfileSchema, updatePhoneSchema, updateEmailSchema, confirmEmailChangeSchema } from '../schemas/index.js';
import { successResponse } from '../middleware/error-handler.js';
import { requireAuth, setSessionCookie, type CookieSameSite } from '../middleware/session.middleware.js';
import { setCsrfCookie } from '../middleware/csrf.middleware.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type { GetProfileUseCase, UpdateProfileUseCase, UpdatePhoneUseCase, RequestEmailChangeUseCase, CompleteEmailChangeUseCase } from '../../../../application/use-cases/profile.use-cases.js';
import type { SendPhoneVerificationUseCase } from '../../../../application/use-cases/phone-verification.use-cases.js';
import type { ListSessionsUseCase, RevokeSessionUseCase } from '../../../../application/use-cases/session.use-cases.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';

interface ProfileRoutesDeps {
  getProfile: GetProfileUseCase;
  updateProfile: UpdateProfileUseCase;
  updatePhone: UpdatePhoneUseCase;
  sendPhoneVerification: SendPhoneVerificationUseCase;
  requestEmailChange: RequestEmailChangeUseCase;
  completeEmailChange: CompleteEmailChangeUseCase;
  listSessions: ListSessionsUseCase;
  revokeSession: RevokeSessionUseCase;
  isTrustedProxy: (ip: string) => boolean;
  cookieName: string;
  cookieSecret: KeyLike;
  cookieDomain: string;
  cookieSameSite: CookieSameSite;
  csrfSigningKey: KeyLike;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const getAuth = (ctx: any) => (ctx as { auth: ReturnType<typeof requireAuth> | null }).auth;

export function createProfileRoutes(deps: ProfileRoutesDeps) {
  return new Elysia({ prefix: '' })
    .get('/profile', async (ctx) => {
      const authCtx = requireAuth(getAuth(ctx));
      const profile = await deps.getProfile.execute(authCtx.userId);
      return successResponse(profile);
    })

    .patch('/profile', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const parsed = updateProfileSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const profile = await deps.updateProfile.execute({
        userId: authCtx.userId,
        ...(parsed.first_name !== undefined && { firstName: parsed.first_name }),
        ...(parsed.last_name !== undefined && { lastName: parsed.last_name }),
        ...(parsed.username !== undefined && { username: parsed.username }),
        ...(parsed.avatar_url !== undefined && parsed.avatar_url !== null && { avatarUrl: parsed.avatar_url }),
        ipAddress: ip,
        userAgent,
      });

      return successResponse(profile);
    })

    .patch('/profile/phone', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const parsed = updatePhoneSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.sendPhoneVerification.execute({
        userId: authCtx.userId,
        phoneNumber: parsed.phone_number,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Verification SMS sent. Your phone number will update after confirmation.' });
    })

    .patch('/profile/email', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const parsed = updateEmailSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.requestEmailChange.execute({
        userId: authCtx.userId,
        newEmail: parsed.new_email,
        password: parsed.password,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'A verification code has been sent to your new email address.' });
    })

    .post('/profile/email/confirm', async (ctx) => {
      const { body, request, server, set } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const parsed = confirmEmailChangeSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const result = await deps.completeEmailChange.execute({
        userId: authCtx.userId,
        otp: parsed.otp,
        ipAddress: ip,
        userAgent,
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

      return successResponse({ message: 'Email address updated. You have been logged out of all other sessions.' });
    })

    .get('/sessions', async (ctx) => {
      const authCtx = requireAuth(getAuth(ctx));
      const sessions = await deps.listSessions.execute({
        userId: authCtx.userId,
        currentSessionId: authCtx.sessionId,
      });
      return successResponse(sessions);
    })

    .delete('/sessions/:sessionId', async (ctx) => {
      const { params, request, server } = ctx;
      const authCtx = requireAuth(getAuth(ctx));
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.revokeSession.execute({
        sessionIdToRevoke: params.sessionId,
        requestingUserId: authCtx.userId,
        ipAddress: ip,
        userAgent,
      });

      return successResponse({ message: 'Session revoked.' });
    });
}
