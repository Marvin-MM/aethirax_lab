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
import {
  codeConfirmSchema,
  csrfOnlySchema,
  passkeyAssertionSchema,
  passkeyRegistrationSchema,
  passwordChangeSchema,
  passwordStepUpSchema,
  profileUpdateSchema,
  recoveryEmailChangeSchema,
  renamePasskeySchema,
  totpActivateSchema,
  type AccountOverview,
  type SecurityView,
} from '@aethirax/contracts';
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
import type { IRecoveryRequestRepository } from '../../../recovery/ports/recovery.ports.js';
import type { RecoveryEmailService } from '../../../identity/application/recovery-email.use-cases.js';
import type { AccountApiService, AccountCaller } from '../../application/account-api.service.js';
import type { UpdateProfileUseCase } from '../../../../application/use-cases/profile.use-cases.js';
import type { ChangePasswordUseCase } from '../../../../application/use-cases/password.use-cases.js';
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
  /** Sessions, apps and activity: the same views as the Account API (§11). */
  accountViews: AccountApiService;
  updateProfile: UpdateProfileUseCase;
  changePassword: ChangePasswordUseCase;
  recoveryEmail: RecoveryEmailService;
  recoveryRequests: IRecoveryRequestRepository;
}

/** The portal is not an OAuth client; this labels its Account API calls in audit. */
const PORTAL_CLIENT_ID = 'aethirax-account-portal';

type Ctx = { request: Request; body: unknown; params: Record<string, string> };

interface Principal {
  user: User;
  session: SsoSession;
  secret: string;
  meta: { ipAddress: string; userAgent: string };
}

const renameSchema = renamePasskeySchema;
const activityQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.string().max(200).optional(),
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

  async function securityView(p: Principal): Promise<SecurityView> {
    const [passkeys, counts, remaining, recoveryEmail] = await Promise.all([
      deps.passkeys.list(p.user.id),
      deps.inventory.count(p.user.id),
      deps.recoveryCodes.countRemaining(p.user.id),
      deps.recoveryEmail.get(p.user.id),
    ]);
    const lastStepUp = p.session.authentication.lastStepUpAt;
    const stepUpMethods: ('passkey' | 'password')[] = [];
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
      recovery_email: { email: recoveryEmail.email, verified: recoveryEmail.verified, pending_email: recoveryEmail.pendingEmail },
    };
  }

  async function overview(p: Principal): Promise<AccountOverview> {
    const [counts, remaining, recoveryEmail, recovery] = await Promise.all([
      deps.inventory.count(p.user.id),
      deps.recoveryCodes.countRemaining(p.user.id),
      deps.recoveryEmail.get(p.user.id),
      deps.recoveryRequests.findActiveForUser(p.user.id),
    ]);
    return {
      csrf_token: generateCsrfToken(p.session.handle, deps.csrfKeyRing),
      profile: {
        sub: p.user.id,
        email: p.user.email,
        email_verified: p.user.emailVerified,
        first_name: p.user.firstName,
        last_name: p.user.lastName,
        avatar_url: p.user.avatarUrl,
        created_at: p.user.createdAt.toISOString(),
      },
      security: {
        totp_enabled: counts.totp > 0,
        passkeys: counts.passkeys,
        recovery_codes_remaining: remaining,
        recovery_email_set: !!recoveryEmail.email && recoveryEmail.verified,
        password_set: p.user.passwordHash !== null,
      },
      recovery_pending: recovery !== null,
    };
  }

  function caller(p: Principal): AccountCaller {
    return { userId: p.user.id, sid: p.session.handle, clientId: PORTAL_CLIENT_ID, ipAddress: p.meta.ipAddress, userAgent: p.meta.userAgent };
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
      .get('/overview', async ({ request, body, params }) => overview(await principal({ request, body, params } as Ctx)))

      // ---- Profile and password ----
      .patch('/profile', async ({ request, body, params }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, profileUpdateSchema);
        await deps.updateProfile.execute({ userId: p.user.id, firstName: input.first_name, lastName: input.last_name, ...p.meta });
        return overview(await principal({ request, body, params } as Ctx));
      })
      .post('/password', async ({ request, body, params, set }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, passwordChangeSchema);
        let rotated;
        if (p.user.passwordHash) {
          if (!input.current_password) throw new ValidationError('Invalid request', ['Enter your current password']);
          rotated = await deps.changePassword.execute({ userId: p.user.id, currentSessionHandle: p.session.handle, currentPassword: input.current_password, newPassword: input.new_password, ...p.meta });
        } else {
          // First password on a social-only account: proven by a fresh step-up instead.
          requireFreshStepUp(p);
          rotated = await deps.changePassword.setInitialPassword({ userId: p.user.id, currentSessionHandle: p.session.handle, newPassword: input.new_password, ...p.meta });
        }
        // Other sessions were signed out and this one rotated: re-issue its cookies.
        await deps.cookies.issue(set as { headers: Record<string, unknown> }, rotated, { legacy: false });
        return { password_changed: true };
      })

      // ---- Sessions, apps, activity (§11 views) ----
      .get('/sessions', async ({ request, body, params }) => {
        const p = await principal({ request, body, params } as Ctx);
        return { csrf_token: generateCsrfToken(p.session.handle, deps.csrfKeyRing), sessions: await deps.accountViews.sessions(caller(p)) };
      })
      .delete('/sessions/:handle', async ({ request, body, params, set }) => {
        const ctx: Ctx = { request, body, params };
        const { p } = await mutation(ctx, csrfOnlySchema);
        const handle = ctx.params['handle']!;
        await deps.accountViews.revokeSession(caller(p), handle);
        if (handle === p.session.handle) deps.cookies.clearAll(set as { headers: Record<string, unknown> });
        return { revoked: true, signed_out: handle === p.session.handle };
      })
      .post('/sessions/revoke-others', async ({ request, body, params }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        return { revoked: await deps.accountViews.revokeOtherSessions(caller(p)) };
      })
      .get('/apps', async ({ request, body, params }) => {
        const p = await principal({ request, body, params } as Ctx);
        return { csrf_token: generateCsrfToken(p.session.handle, deps.csrfKeyRing), apps: await deps.accountViews.apps(p.user.id) };
      })
      .delete('/apps/:client_id', async ({ request, body, params }) => {
        const ctx: Ctx = { request, body, params };
        const { p } = await mutation(ctx, csrfOnlySchema);
        await deps.accountViews.revokeApp(caller(p), ctx.params['client_id']!);
        return { revoked: true };
      })
      .get('/activity', async ({ request, body, params, query }) => {
        const p = await principal({ request, body, params } as Ctx);
        const q = activityQuerySchema.safeParse(query);
        if (!q.success) throw new ValidationError('Invalid request', q.error.issues.map((i) => i.message));
        return deps.accountViews.activity(p.user.id, q.data.limit, q.data.cursor ?? null);
      })

      // ---- Recovery e-mail (§6.4): step-up to change or remove ----
      .post('/recovery-email', async ({ request, body, params }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, recoveryEmailChangeSchema);
        requireFreshStepUp(p);
        await deps.recoveryEmail.requestChange(p.user.id, input.email, p.meta);
        return securityView(p);
      })
      .post('/recovery-email/verify', async ({ request, body, params }) => {
        const { p, input } = await mutation({ request, body, params } as Ctx, codeConfirmSchema);
        await deps.recoveryEmail.confirmChange(p.user.id, input.code, p.meta);
        return securityView(p);
      })
      .delete('/recovery-email', async ({ request, body, params }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        requireFreshStepUp(p);
        await deps.recoveryEmail.remove(p.user.id, p.meta);
        return securityView(p);
      })

      // ---- Sign out of this browser (ends the SSO session and the apps signed in under it) ----
      .post('/sign-out', async ({ request, body, params, set }) => {
        const { p } = await mutation({ request, body, params } as Ctx, csrfOnlySchema);
        await deps.sessions.revoke(p.session.handle, 'logout');
        deps.cookies.clearAll(set as { headers: Record<string, unknown> });
        return { signed_out: true };
      })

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
