/**
 * MFA management routes (Priority 11): TOTP setup/activate, disable,
 * recovery code regeneration. All require an authenticated session; setup,
 * activate, disable, and regenerate additionally require step-up (fresh
 * re-auth within the last 5 minutes).
 *
 * /mfa/verify (completing an MFA login with the pre-auth token) lives in
 * auth.routes.ts since it runs BEFORE a session exists.
 */
import Elysia from 'elysia';
import { totpActivateSchema } from '../schemas/index.js';
import { successResponse } from '../middleware/error-handler.js';
import { requireAuth } from '../middleware/session.middleware.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import type {
  SetupTotpUseCase,
  ActivateTotpUseCase,
  DisableMfaUseCase,
  RegenerateRecoveryCodesUseCase,
} from '../../../../application/use-cases/mfa.use-cases.js';

interface MfaRoutesDeps {
  setupTotp: SetupTotpUseCase;
  activateTotp: ActivateTotpUseCase;
  disableMfa: DisableMfaUseCase;
  regenerateRecoveryCodes: RegenerateRecoveryCodesUseCase;
  isTrustedProxy: (ip: string) => boolean;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const getAuth = (ctx: any) => (ctx as { auth: ReturnType<typeof requireAuth> | null }).auth;

export function createMfaRoutes(deps: MfaRoutesDeps) {
  return new Elysia({ prefix: '/mfa' })
    .post('/totp/setup', async (ctx) => {
      const { request, server } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const result = await deps.setupTotp.execute({ userId: authCtx.userId, ipAddress: ip, userAgent });

      return successResponse({ secret: result.secret, otpauthUri: result.otpauthUri });
    })

    // Step-up required: a stolen session must not be able to silently
    // enroll an attacker's MFA factor and lock out the real owner.
    .post('/totp/activate', async (ctx) => {
      const { body, request, server } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const parsed = totpActivateSchema.parse(body);
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const result = await deps.activateTotp.execute({
        userId: authCtx.userId, code: parsed.code, ipAddress: ip, userAgent,
      });

      return successResponse({
        message: 'MFA activated. Store these recovery codes somewhere safe — they will not be shown again.',
        recoveryCodes: result.recoveryCodes,
      });
    })

    .post('/disable', async (ctx) => {
      const { request, server } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      await deps.disableMfa.execute({ userId: authCtx.userId, ipAddress: ip, userAgent });

      return successResponse({ message: 'MFA disabled.' });
    })

    .post('/recovery-codes/regenerate', async (ctx) => {
      const { request, server } = ctx;
      const authCtx = requireStepUp(requireAuth(getAuth(ctx)));
      const ip = resolveClientIp({ request, server, isTrustedProxy: deps.isTrustedProxy });
      const userAgent = request.headers.get('user-agent') ?? '';

      const result = await deps.regenerateRecoveryCodes.execute({ userId: authCtx.userId, ipAddress: ip, userAgent });

      return successResponse({
        message: 'Recovery codes regenerated. Store these somewhere safe — they will not be shown again.',
        recoveryCodes: result.recoveryCodes,
      });
    });
}
