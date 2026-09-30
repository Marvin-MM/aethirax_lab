/**
 * Account portal — security settings (§9.3, §17.5 `/account/security`) on
 * the private Interaction API listener: `/internal/interaction/v1/account/*`.
 *
 * - Authenticated by the user's Aethirax SSO session cookie, forwarded by
 *   the web app (the internal secret authenticates the web app itself).
 * - Every mutation carries a CSRF token bound to the session handle; each
 *   GET returns a fresh one for the page to render.
 * - Adding or removing a factor and regenerating recovery codes require a
 *   fresh step-up (STEP_UP_FRESHNESS_MINUTES). Step-up accepts a
 *   user-verified passkey, or the password (+ the TOTP / recovery code when
 *   TOTP is enabled). A session created moments ago (e.g. right after
 *   signup) is itself fresh, so the signup passkey prompt needs no extra
 *   step.
 * - Responses never include credential IDs, public keys or secrets, apart
 *   from the TOTP secret during setup and recovery codes, shown once.
 */
import Elysia from 'elysia';
import QRCode from 'qrcode';
import { z, type ZodType } from 'zod';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { passkeyAssertionSchema, passkeyRegistrationSchema, csrfOnlySchema } from '@aethirax/contracts';
import type { PasskeyService } from '../../../credential/application/passkey.service.js';
import type { ISecondFactorInventory } from '../../../credential/ports/second-factor-inventory.port.js';
import type { SessionService } from '../../../session/application/session.service.js';
import type { SsoSession } from '../../../session/domain/sso-session.js';
import type { SessionCookies } from '../../../session/adapters/http/session-cookies.js';
import type { ValidateSessionCookieUseCase } from '../../../../application/use-cases/validate-session-cookie.use-case.js';
import type {
  ActivateTotpUseCase,
  DisableMfaUseCase,
  RegenerateRecoveryCodesUseCase,
  SetupTotpUseCase,
  StepUpUseCase,
} from '../../../../application/use-cases/mfa.use-cases.js';
import type { IAuditLogRepository, IRecoveryCodeRepository, IUserRepository } from '../../../../ports/outbound/index.js';
import type { User } from '../../../../domain/entities/index.js';
import type { AccountDeletionService } from '../../../recovery/application/account-deletion.service.js';
import { generateCsrfToken, verifyCsrfToken } from '../../../../shared/crypto/csrf-signer.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';
import { CsrfError, StepUpRequiredError, UnauthorizedError, ValidationError } from '../../../../shared/errors/index.js';
import { parseCookieHeader } from '../../../../shared/http/cookies.js';
import { STEP_UP_FRESHNESS_MINUTES } from '../../../../shared/constants.js';
import { AuditEventType } from '../../../../shared/types/index.js';

const TRUSTED_CLIENT_IP_HEADER = 'x-aethirax-client-ip';
const TRUSTED_USER_AGENT_HEADER = 'x-aethirax-user-agent';

export interface AccountPortalDeps {
  /** Authenticates the calling web app (same check as the Interaction API). */
  authenticateCaller: (request: Request) => void;
  cookies: SessionCookies;
  validateCookie: ValidateSessionCookieUseCase;
  sessions: SessionService;
  users: IUserRepository;
  csrfKeyRing: KeyLike;
  passkeys: PasskeyService;
  inventory: ISecondFactorInventory;
  recoveryCodes: IRecoveryCodeRepository;
  stepUp: StepUpUseCase;
  setupTotp: SetupTotpUseCase;
  activateTotp: ActivateTotpUseCase;
  disableTotp: DisableMfaUseCase;
  regenerateRecoveryCodes: RegenerateRecoveryCodesUseCase;
  deletion: AccountDeletionService;
  audit: IAuditLogRepository;
}

type Ctx = { request: Request; body: unknown; params: Record<string, string> };

interface Principal {
  user: User;
  session: SsoSession;
  secret: string;
  meta: { ipAddress: string; userAgent: string };
}

const passwordStepUpSchema = z.object({
  csrf_token: z.string().min(20).max(256),
  password: z.string().min(1).max(1024),
  code: z.string().trim().min(6).max(64).optional(),
});
const renameSchema = z.object({
  csrf_token: z.string().min(20).max(256),
  device_name: z.string().trim().min(1).max(100),
});
const totpActivateSchema = z.object({
  csrf_token: z.string().min(20).max(256),
  code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code'),
});

function parse<T>(schema: ZodType<T>, body: unknown): T {
  const result = schema.safeParse(body ?? {});
  if (!result.success) throw new ValidationError('Invalid request', result.error.issues.map((i) => i.message));
  return result.data;
}

export function createAccountPortalApi(deps: AccountPortalDeps) {
  async function principal(ctx: Ctx): Promise<Principal> {
    deps.authenticateCaller(ctx.request);
    const jar = parseCookieHeader(ctx.request.headers.get('cookie'));
    const raw = jar[deps.cookies.sessionCookieName];
    if (!raw) throw new UnauthorizedError();
    const validated = await deps.validateCookie.execute(raw);
    if (!validated.valid || !validated.session || !validated.secret) throw new UnauthorizedError();
    const user = await deps.users.findById(validated.session.userId);
    if (!user || !user.isActive || user.status !== 'active') throw new UnauthorizedError();
    return {
      user,
      session: validated.session,
      secret: validated.secret,
      meta: {
        ipAddress: ctx.request.headers.get(TRUSTED_CLIENT_IP_HEADER)?.trim() || 'unknown',
        userAgent: (ctx.request.headers.get(TRUSTED_USER_AGENT_HEADER) ?? '').slice(0, 512),
      },
    };
  }

  function assertCsrf(p: Principal, token: string): void {
    if (!verifyCsrfToken(token, p.session.handle, deps.csrfKeyRing)) throw new CsrfError();
  }

  /** Authenticated + CSRF-checked mutation. */
  async function mutation<T extends { csrf_token: string }>(ctx: Ctx, schema: ZodType<T>): Promise<{ p: Principal; input: T }> {
    const p = await principal(ctx);
    const input = parse(schema, ctx.body);
    assertCsrf(p, input.csrf_token);
    return { p, input };
  }

  function stepUpFresh(session: SsoSession, now = Date.now()): boolean {
    const at = session.authentication.lastStepUpAt;
    return !!at && now - at.getTime() <= STEP_UP_FRESHNESS_MINUTES * 60 * 1000;
  }

  function requireFreshStepUp(p: Principal): void {
    if (!stepUpFresh(p.session)) throw new StepUpRequiredError();
  }

  async function securityView(p: Principal): Promise<Record<string, unknown>> {
    const [passkeys, counts, remaining] = await Promise.all([
      deps.passkeys.list(p.user.id),
      deps.inventory.count(p.user.id),
      deps.recoveryCodes.countRemaining(p.user.id),
    ]);
    const lastStepUp = p.session.authentication.lastStepUpAt;
    const stepUpMethods: string[] = [];
    if (counts.passkeys > 0) stepUpMethods.push('passkey');
    if (p.user.passwordHash && (p.user.mfaEnabled || counts.passkeys === 0)) stepUpMethods.push('password');
    return {
      csrf_token: generateCsrfToken(p.session.handle, deps.csrfKeyRing),
      step_up: {
        fresh: stepUpFresh(p.session),
        expires_at: lastStepUp ? new Date(lastStepUp.getTime() + STEP_UP_FRESHNESS_MINUTES * 60 * 1000).toISOString() : null,
        methods: stepUpMethods,
        password_requires_code: p.user.mfaEnabled,
      },
      password: { set: p.user.passwordHash !== null },
      passkeys: passkeys.map((k) => ({
        id: k.id,
        device_name: k.deviceName,
        synced: k.synced,
        created_at: k.createdAt.toISOString(),
        last_used_at: k.lastUsedAt?.toISOString() ?? null,
      })),
      totp: { enabled: counts.totp > 0 },
      recovery_codes: { remaining },
    };
  }

  function auditStepUp(p: Principal, method: string): void {
    void deps.audit.create({
      id: crypto.randomUUID(),
      userId: p.user.id,
      eventType: AuditEventType.STEP_UP_COMPLETED,
      ipAddress: p.meta.ipAddress,
      userAgent: p.meta.userAgent,
      metadata: { method, channel: 'account_portal', sessionHandle: p.session.handle },
    });
  }

  return new Elysia({ name: 'account-portal-api' })
    .group('/internal/interaction/v1/account', (app) => app
      .get('/security', async ({ request, body, params }) => securityView(await principal({ request, body, params } as Ctx)))

      // ---- Step-up ----
      .post('/step-up/passkey/options', async ({ request, body, params }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        return { options: await deps.passkeys.authenticationOptions('step_up', p.session.handle, p.user.id) };
      })
      .post('/step-up/passkey', async ({ request, body, params }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, passkeyAssertionSchema);
        const verified = await deps.passkeys.verifyAuthentication('step_up', p.session.handle, input.response as unknown as AuthenticationResponseJSON, p.meta);
        if (verified.userId !== p.user.id) throw new UnauthorizedError();
        await deps.sessions.stepUpByHandle(p.session.handle, [{ method: 'passkey', userVerified: verified.userVerified }]);
        auditStepUp(p, 'passkey');
        return securityView(await principal({ request, body, params } as Ctx));
      })
      .post('/step-up', async ({ request, body, params }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, passwordStepUpSchema);
        await deps.stepUp.execute({
          userId: p.user.id,
          sessionHandle: p.session.handle,
          password: input.password,
          ...(input.code && { mfaCode: input.code }),
          ipAddress: p.meta.ipAddress,
          userAgent: p.meta.userAgent,
        });
        return securityView(await principal({ request, body, params } as Ctx));
      })

      // ---- Passkeys ----
      .post('/passkeys/registration/options', async ({ request, body, params }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        requireFreshStepUp(p);
        const displayName = `${p.user.firstName} ${p.user.lastName}`.trim();
        return { options: await deps.passkeys.registrationOptions({ id: p.user.id, email: p.user.email, displayName }, p.session.handle) };
      })
      .post('/passkeys/registration', async ({ request, body, params }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, passkeyRegistrationSchema);
        requireFreshStepUp(p);
        const passkey = await deps.passkeys.verifyRegistration(
          { id: p.user.id, email: p.user.email },
          p.session.handle,
          input.response as unknown as RegistrationResponseJSON,
          input.device_name ?? null,
          p.meta,
        );
        return { passkey: { id: passkey.id, device_name: passkey.deviceName, synced: passkey.synced }, security: await securityView(p) };
      })
      .patch('/passkeys/:id', async ({ request, body, params }) => {
        const ctx: Ctx = { request, body, params };
        const { p, input } = await mutation(ctx, renameSchema);
        await deps.passkeys.rename(p.user.id, ctx.params['id']!, input.device_name, p.meta);
        return securityView(p);
      })
      .delete('/passkeys/:id', async ({ request, body, params }) => {
        const ctx: Ctx = { request, body, params };
        const { p } = await mutation(ctx, csrfOnlySchema);
        requireFreshStepUp(p);
        await deps.passkeys.revoke(p.user.id, ctx.params['id']!, p.meta);
        return securityView(p);
      })

      // ---- TOTP ----
      .post('/totp/setup', async ({ request, body, params }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        requireFreshStepUp(p);
        const setup = await deps.setupTotp.execute({ userId: p.user.id, ...p.meta });
        const qrSvg = await QRCode.toString(setup.otpauthUri, { type: 'svg', errorCorrectionLevel: 'M', margin: 1 });
        return { secret: setup.secret, otpauth_uri: setup.otpauthUri, qr_svg: qrSvg };
      })
      .post('/totp/activate', async ({ request, body, params }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, totpActivateSchema);
        const { recoveryCodes } = await deps.activateTotp.execute({ userId: p.user.id, code: input.code, ...p.meta });
        return { recovery_codes: recoveryCodes, security: await securityView(p) };
      })
      .delete('/totp', async ({ request, body, params }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        requireFreshStepUp(p);
        await deps.disableTotp.execute({ userId: p.user.id, ...p.meta });
        return securityView(p);
      })

      // ---- Account deletion (§10.4): step-up, soft delete, signed out everywhere ----
      .post('/delete', async ({ request, body, params, set }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        requireFreshStepUp(p);
        const hardDeleteAfter = await deps.deletion.schedule(p.user.id, p.meta);
        deps.cookies.clearAll(set as { headers: Record<string, unknown> });
        return { deletion_scheduled: true, hard_delete_after: hardDeleteAfter.toISOString() };
      })

      // ---- Recovery codes (shown once) ----
      .post('/recovery-codes', async ({ request, body, params }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        requireFreshStepUp(p);
        const { recoveryCodes } = await deps.regenerateRecoveryCodes.execute({ userId: p.user.id, ...p.meta });
        return { recovery_codes: recoveryCodes };
      }),
    );
}
