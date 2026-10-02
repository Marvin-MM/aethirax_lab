/**
 * Admin API v1 (§14.6): `/api/admin/v1/*`, API only (the admin UI is
 * deferred).
 *
 * Access:
 * - only Aethirax staff administrators (`users.is_staff_admin`, unrelated to
 *   any product role), in an `admin`-class session (15 min idle / 4 h
 *   absolute) at AAL2, carried by the separate `__Host-aethirax_admin`
 *   cookie (SameSite=Strict) that an `admin_sign_in` interaction issues;
 * - optional IP allowlist (ADMIN_IP_ALLOWLIST);
 * - every mutation: Origin = the Aethirax origin and an `X-CSRF-Token`
 *   bound to the admin session (from GET /session); `Idempotency-Key` is
 *   honoured;
 * - destructive actions require a fresh step-up;
 * - every action is audited with actor_type = admin.
 * No impersonation: nothing here signs anyone in as a user.
 */
import Elysia from 'elysia';
import { z, type ZodType } from 'zod';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { SessionCookies } from '../../../session/adapters/http/session-cookies.js';
import type { SessionService } from '../../../session/application/session.service.js';
import type { SsoSession } from '../../../session/domain/sso-session.js';
import { maskIp } from '../../../session/domain/device.js';
import type { PasskeyService } from '../../../credential/application/passkey.service.js';
import type { StepUpUseCase } from '../../../../application/use-cases/mfa.use-cases.js';
import type { IClientRepository } from '../../../oidc/ports/oidc.ports.js';
import type { OAuthClient } from '../../../oidc/domain/client.js';
import { SIGNING_ALGS } from '../../../oidc/domain/signing-alg.js';
import type { ClientRegistrationService } from '../../../oidc/application/client-registration.service.js';
import type { SigningKeyService } from '../../../oidc/application/signing-key.service.js';
import type { GrantRevocationService } from '../../../oidc/application/grant-revocation.service.js';
import type { WebhookSubscriptionService } from '../../../events/application/webhook-subscription.service.js';
import type { IWebhookSubscriptionRepository, WebhookSubscription } from '../../../events/ports/webhook.ports.js';
import type { KillSwitchService } from '../../../platform/application/kill-switch.service.js';
import type { IIdempotencyStore } from '../../../platform/ports/idempotency.port.js';
import { idempotent, requestHash } from '../../../platform/application/idempotent.js';
import type { AuditChainVerifier } from '../../../audit/application/audit-chain-verifier.js';
import type { AccountRecoveryService } from '../../../recovery/application/account-recovery.service.js';
import type { IAdminQueries } from '../../ports/admin-queries.port.js';
import type { IAuditLogRepository, IUserRepository } from '../../../../ports/outbound/index.js';
import type { User } from '../../../../domain/entities/index.js';
import { generateCsrfToken, verifyCsrfToken } from '../../../../shared/crypto/csrf-signer.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';
import { AuthError, CsrfError, NotFoundError, OriginNotAllowedError, StepUpRequiredError, UnauthorizedError, ValidationError } from '../../../../shared/errors/index.js';
import { parseCookieHeader } from '../../../../shared/http/cookies.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';
import { STEP_UP_FRESHNESS_MINUTES } from '../../../../shared/constants.js';
import { ACR_AAL2 } from '../../../credential/domain/assurance.js';
import { AuditEventType } from '../../../../shared/types/index.js';

export const ADMIN_API_PREFIX = '/api/admin/v1';

export interface AdminApiDeps {
  publicOrigin: string;
  /** Empty: no IP restriction. */
  isAllowedIp: ((ip: string) => boolean) | null;
  isTrustedProxy: (ip: string) => boolean;
  cookies: SessionCookies;
  sessions: SessionService;
  users: IUserRepository;
  csrfKeyRing: KeyLike;
  stepUp: StepUpUseCase;
  passkeys: PasskeyService;
  clients: IClientRepository;
  registration: ClientRegistrationService;
  webhooks: WebhookSubscriptionService;
  webhookRepo: IWebhookSubscriptionRepository;
  signingKeys: SigningKeyService;
  revocation: GrantRevocationService;
  killSwitches: KillSwitchService;
  recovery: AccountRecoveryService;
  queries: IAdminQueries;
  auditChain: AuditChainVerifier;
  idempotency: IIdempotencyStore;
  audit: IAuditLogRepository;
}

interface Admin {
  user: User;
  session: SsoSession;
  secret: string;
  ip: string;
  userAgent: string;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Ctx = { request: Request; body: unknown; params: Record<string, string>; query: Record<string, string | undefined>; set: { headers: Record<string, unknown>; status?: number | string }; server: any };

function parse<T>(schema: ZodType<T>, body: unknown): T {
  const result = schema.safeParse(body ?? {});
  if (!result.success) throw new ValidationError('Invalid request', result.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`));
  return result.data;
}

const clientUpdateSchema = z.object({
  name: z.string().trim().min(1).max(200).optional(),
  branding: z.object({
    display_name: z.string().trim().min(1).max(80),
    logo_url: z.string().url().nullable().optional(),
    primary_color: z.string().nullable().optional(),
    accent_color: z.string().nullable().optional(),
  }).optional(),
  redirect_uris: z.array(z.string().max(2048)).max(20).optional(),
  post_logout_redirect_uris: z.array(z.string().max(2048)).max(20).optional(),
  return_urls: z.array(z.string().max(2048)).max(20).optional(),
  allowed_scopes: z.array(z.string().max(100)).max(30).optional(),
  allowed_resources: z.array(z.string().url().max(2048)).max(10).optional(),
  access_token_ttl_seconds: z.number().int().min(300).max(3600).optional(),
  backchannel_logout_uri: z.string().url().max(2048).nullable().optional(),
  default_acr: z.string().max(100).nullable().optional(),
  id_token_signed_response_alg: z.enum(SIGNING_ALGS).optional(),
}).strict();

const clientCreateSchema = clientUpdateSchema.extend({
  name: z.string().trim().min(1).max(200),
  type: z.enum(['confidential_web', 'native']),
  redirect_uris: z.array(z.string().max(2048)).min(1).max(20),
}).strict();

function clientView(c: OAuthClient): Record<string, unknown> {
  return {
    client_id: c.clientId, name: c.name, type: c.type, status: c.status, token_endpoint_auth_method: c.tokenEndpointAuthMethod,
    redirect_uris: c.redirectUris, post_logout_redirect_uris: c.postLogoutRedirectUris, return_urls: c.returnUrls,
    allowed_scopes: c.allowedScopes, allowed_resources: c.allowedResources, access_token_ttl_seconds: c.accessTokenTtlSeconds,
    refresh_idle_ttl_seconds: c.refreshIdleTtlSeconds, refresh_absolute_ttl_seconds: c.refreshAbsoluteTtlSeconds,
    backchannel_logout_uri: c.backchannelLogoutUri, default_acr: c.defaultAcr, id_token_signed_response_alg: c.idTokenSignedResponseAlg, branding: c.branding,
  };
}

function webhookView(w: WebhookSubscription): Record<string, unknown> {
  return { id: w.id, url: w.url, event_types: w.eventTypes, status: w.status, created_at: w.createdAt.toISOString() };
}

export function createAdminApi(deps: AdminApiDeps) {
  function deny(ctx: Ctx, reason: string, userId: string | null): void {
    void deps.audit.create({
      id: crypto.randomUUID(), userId, eventType: AuditEventType.ADMIN_ACCESS_DENIED,
      ipAddress: resolveClientIp({ request: ctx.request, server: ctx.server, isTrustedProxy: deps.isTrustedProxy }),
      userAgent: (ctx.request.headers.get('user-agent') ?? '').slice(0, 512), actorType: 'admin', severity: 'warning',
      metadata: { reason, path: new URL(ctx.request.url).pathname },
    });
  }

  async function authenticate(ctx: Ctx): Promise<Admin> {
    const ip = resolveClientIp({ request: ctx.request, server: ctx.server, isTrustedProxy: deps.isTrustedProxy });
    if (deps.isAllowedIp && !deps.isAllowedIp(ip)) {
      deny(ctx, 'ip_not_allowed', null);
      throw new AuthError('Administrator access is not allowed from this network.', 'FORBIDDEN', 403);
    }
    const secret = parseCookieHeader(ctx.request.headers.get('cookie'))[deps.cookies.adminCookieName];
    if (!secret) throw new UnauthorizedError('Administrator sign-in required.');
    const result = await deps.sessions.validate(secret);
    if (!result.valid || result.session.sessionClass !== 'admin') throw new UnauthorizedError('Administrator sign-in required.');
    const user = await deps.users.findById(result.session.userId);
    if (!user || !user.isActive || user.status !== 'active' || !user.isStaffAdmin) {
      deny(ctx, 'not_staff_admin', result.session.userId);
      throw new AuthError('Administrator access required.', 'FORBIDDEN', 403);
    }
    if (result.session.authentication.acr !== ACR_AAL2) {
      deny(ctx, 'not_aal2', user.id);
      throw new AuthError('Administrator sessions require two-factor authentication.', 'FORBIDDEN', 403);
    }
    return { user, session: result.session, secret, ip, userAgent: (ctx.request.headers.get('user-agent') ?? '').slice(0, 512) };
  }

  function stepUpFresh(session: SsoSession): boolean {
    const at = session.authentication.lastStepUpAt;
    return !!at && Date.now() - at.getTime() <= STEP_UP_FRESHNESS_MINUTES * 60 * 1000;
  }

  function audit(admin: Admin, action: string, metadata: Record<string, unknown> = {}): void {
    void deps.audit.create({
      id: crypto.randomUUID(), userId: admin.user.id, eventType: AuditEventType.ADMIN_ACTION,
      ipAddress: admin.ip, userAgent: admin.userAgent, actorType: 'admin',
      severity: 'warning', metadata: { action, sessionHandle: admin.session.handle, ...metadata },
    });
  }

  /** Read: authenticated + audited. */
  async function read<T>(raw: unknown, action: string, run: (a: Admin, ctx: Ctx) => Promise<T>): Promise<T> {
    const ctx = raw as Ctx;
    const admin = await authenticate(ctx);
    const result = await run(admin, ctx);
    audit(admin, action, { params: ctx.params });
    return result;
  }

  /** Mutation: Origin + CSRF, step-up when destructive, Idempotency-Key, audited. */
  async function mutate(raw: unknown, action: string, options: { destructive: boolean }, run: (a: Admin, ctx: Ctx) => Promise<unknown>): Promise<unknown> {
    const ctx = raw as Ctx;
    const admin = await authenticate(ctx);
    const origin = ctx.request.headers.get('origin');
    if (origin !== deps.publicOrigin) throw new OriginNotAllowedError();
    const csrf = ctx.request.headers.get('x-csrf-token') ?? '';
    if (!verifyCsrfToken(csrf, `admin:${admin.session.handle}`, deps.csrfKeyRing)) throw new CsrfError();
    if (options.destructive && !stepUpFresh(admin.session)) throw new StepUpRequiredError();
    const result = await idempotent(deps.idempotency, {
      scope: `admin:${admin.user.id}:${action}`,
      key: ctx.request.headers.get('idempotency-key'),
      hash: requestHash({ params: ctx.params, body: ctx.body ?? null }),
    }, async () => ({ status: 200, body: await run(admin, ctx) }));
    audit(admin, action, { params: ctx.params, destructive: options.destructive });
    return result.body;
  }

  async function clientOr404(clientId: string): Promise<OAuthClient> {
    const client = await deps.clients.findByClientId(clientId);
    if (!client) throw new NotFoundError('Client');
    return client;
  }

  return new Elysia({ name: 'admin-api' })
    .group(ADMIN_API_PREFIX, (app) => app
      // ---- Session ----
      .get('/session', (c) => read(c, 'session.view', async (a) => ({
        user: { id: a.user.id, email: a.user.email },
        csrf_token: generateCsrfToken(`admin:${a.session.handle}`, deps.csrfKeyRing),
        acr: a.session.authentication.acr,
        step_up: { fresh: stepUpFresh(a.session) },
        expires_at: a.session.absoluteExpiresAt.toISOString(),
      })))
      .post('/step-up', (c) => mutate(c, 'session.step_up', { destructive: false }, async (a, ctx) => {
        const input = parse(z.object({ password: z.string().min(1).max(1024), code: z.string().trim().min(6).max(64).optional() }), ctx.body);
        await deps.stepUp.execute({ userId: a.user.id, sessionHandle: a.session.handle, password: input.password, ...(input.code && { mfaCode: input.code }), ipAddress: a.ip, userAgent: a.userAgent });
        return { step_up: { fresh: true } };
      }))
      .post('/step-up/passkey/options', (c) => mutate(c, 'session.step_up_options', { destructive: false }, async (a) => ({
        options: await deps.passkeys.authenticationOptions('step_up', `admin:${a.session.handle}`, a.user.id),
      })))
      .post('/step-up/passkey', (c) => mutate(c, 'session.step_up_passkey', { destructive: false }, async (a, ctx) => {
        const input = parse(z.object({ response: z.record(z.string(), z.unknown()) }), ctx.body);
        const verified = await deps.passkeys.verifyAuthentication('step_up', `admin:${a.session.handle}`, input.response as unknown as AuthenticationResponseJSON, { ipAddress: a.ip, userAgent: a.userAgent });
        if (verified.userId !== a.user.id) throw new UnauthorizedError();
        await deps.sessions.stepUpByHandle(a.session.handle, [{ method: 'passkey', userVerified: verified.userVerified }]);
        return { step_up: { fresh: true } };
      }))
      .post('/sign-out', (c) => mutate(c, 'session.sign_out', { destructive: false }, async (a, ctx) => {
        await deps.sessions.revoke(a.session.handle, 'logout');
        deps.cookies.clearAdmin(ctx.set);
        return { signed_out: true };
      }))

      // ---- Client registry ----
      .get('/clients', (c) => read(c, 'clients.list', async () => ({ clients: (await deps.clients.listAll()).map(clientView) })))
      .get('/clients/:client_id', (c) => read(c, 'clients.view', async (_a, ctx) => clientView(await clientOr404(ctx.params['client_id']!))))
      .post('/clients', (c) => mutate(c, 'clients.create', { destructive: false }, async (_a, ctx) => {
        const input = parse(clientCreateSchema, ctx.body);
        const { client, clientSecret } = await deps.registration.register({
          name: input.name,
          type: input.type,
          redirectUris: input.redirect_uris,
          ...(input.post_logout_redirect_uris && { postLogoutRedirectUris: input.post_logout_redirect_uris }),
          ...(input.return_urls && { returnUrls: input.return_urls }),
          ...(input.allowed_scopes && { allowedScopes: input.allowed_scopes }),
          ...(input.allowed_resources && { allowedResources: input.allowed_resources }),
          ...(input.access_token_ttl_seconds && { accessTokenTtlSeconds: input.access_token_ttl_seconds }),
          ...(input.backchannel_logout_uri && { backchannelLogoutUri: input.backchannel_logout_uri }),
          ...(input.default_acr !== undefined && { defaultAcr: input.default_acr }),
          ...(input.id_token_signed_response_alg && { idTokenSignedResponseAlg: input.id_token_signed_response_alg }),
          ...(input.branding && { branding: { ...input.branding, logo_url: input.branding.logo_url ?? null, primary_color: input.branding.primary_color ?? null, accent_color: input.branding.accent_color ?? null } }),
        });
        // The secret is shown exactly once.
        return { client: clientView(client), client_secret: clientSecret };
      }))
      .patch('/clients/:client_id', (c) => mutate(c, 'clients.update', { destructive: false }, async (_a, ctx) => {
        const input = parse(clientUpdateSchema, ctx.body);
        const client = await deps.registration.update(ctx.params['client_id']!, {
          ...(input.name !== undefined && { name: input.name }),
          ...(input.branding && { branding: { ...input.branding, logo_url: input.branding.logo_url ?? null, primary_color: input.branding.primary_color ?? null, accent_color: input.branding.accent_color ?? null } }),
          ...(input.redirect_uris && { redirectUris: input.redirect_uris }),
          ...(input.post_logout_redirect_uris && { postLogoutRedirectUris: input.post_logout_redirect_uris }),
          ...(input.return_urls && { returnUrls: input.return_urls }),
          ...(input.allowed_scopes && { allowedScopes: input.allowed_scopes }),
          ...(input.allowed_resources && { allowedResources: input.allowed_resources }),
          ...(input.access_token_ttl_seconds !== undefined && { accessTokenTtlSeconds: input.access_token_ttl_seconds }),
          ...(input.backchannel_logout_uri !== undefined && { backchannelLogoutUri: input.backchannel_logout_uri }),
          ...(input.default_acr !== undefined && { defaultAcr: input.default_acr }),
          ...(input.id_token_signed_response_alg && { idTokenSignedResponseAlg: input.id_token_signed_response_alg }),
        });
        return clientView(client);
      }))
      .post('/clients/:client_id/disable', (c) => mutate(c, 'clients.disable', { destructive: true }, async (_a, ctx) =>
        clientView(await deps.registration.setStatus(ctx.params['client_id']!, 'disabled'))))
      .post('/clients/:client_id/enable', (c) => mutate(c, 'clients.enable', { destructive: false }, async (_a, ctx) =>
        clientView(await deps.registration.setStatus(ctx.params['client_id']!, 'active'))))
      .post('/clients/:client_id/secrets/rotate', (c) => mutate(c, 'clients.rotate_secret', { destructive: true }, async (_a, ctx) => {
        const { client, clientSecret } = await deps.registration.rotateSecret(ctx.params['client_id']!);
        return { client_id: client.clientId, client_secret: clientSecret };
      }))

      // ---- Webhook subscriptions ----
      .get('/clients/:client_id/webhooks', (c) => read(c, 'webhooks.list', async (_a, ctx) => {
        const client = await clientOr404(ctx.params['client_id']!);
        return { webhooks: (await deps.webhookRepo.listByClient(client.id)).map(webhookView) };
      }))
      .post('/clients/:client_id/webhooks', (c) => mutate(c, 'webhooks.create', { destructive: false }, async (_a, ctx) => {
        const client = await clientOr404(ctx.params['client_id']!);
        const input = parse(z.object({ url: z.string().max(2048), event_types: z.array(z.string()).min(1).max(20) }), ctx.body);
        const { subscription, secret } = await deps.webhooks.create({ clientInternalId: client.id, url: input.url, eventTypes: input.event_types });
        return { webhook: webhookView(subscription), signing_secret: { kid: secret.kid, secret: secret.value } };
      }))
      .post('/webhooks/:id/rotate-secret', (c) => mutate(c, 'webhooks.rotate_secret', { destructive: true }, async (_a, ctx) => {
        if (!(await deps.webhookRepo.findById(ctx.params['id']!))) throw new NotFoundError('Webhook');
        const secret = await deps.webhooks.rotateSecret(ctx.params['id']!);
        return { signing_secret: { kid: secret.kid, secret: secret.value } };
      }))
      .post('/webhooks/:id/disable', (c) => mutate(c, 'webhooks.disable', { destructive: true }, async (_a, ctx) => {
        if (!(await deps.webhooks.disable(ctx.params['id']!))) throw new NotFoundError('Webhook');
        return { disabled: true };
      }))

      // ---- Signing keys ----
      .get('/signing-keys', (c) => read(c, 'signing_keys.list', async () => ({
        keys: (await deps.signingKeys.list()).map((k) => ({
          kid: k.kid, alg: k.alg, status: k.status, created_at: k.createdAt.toISOString(),
          activated_at: k.activatedAt?.toISOString() ?? null, retire_after: k.retireAfter?.toISOString() ?? null,
        })),
      })))
      .post('/signing-keys/stage', (c) => mutate(c, 'signing_keys.stage', { destructive: false }, async () => ({ kids: await deps.signingKeys.stageNext() })))
      .post('/signing-keys/promote', (c) => mutate(c, 'signing_keys.promote', { destructive: true }, async () => ({ kids: await deps.signingKeys.promoteNext() })))
      .post('/signing-keys/emergency-rotate', (c) => mutate(c, 'signing_keys.emergency_rotate', { destructive: true }, async () => {
        // Playbook: signing key compromise — retire every published key, revoke every grant.
        const rotated = await deps.signingKeys.emergencyRotate();
        const revokedGrants = await deps.revocation.revokeAll('key_compromise');
        return { new_kids: rotated.newKids, retired: rotated.retired, revoked_grants: revokedGrants };
      }))

      // ---- Kill switches ----
      .get('/kill-switches', (c) => read(c, 'kill_switches.list', async () => ({
        kill_switches: (await deps.killSwitches.list()).map((k) => ({ key: k.key, engaged: k.enabled, reason: k.reason, updated_by: k.updatedBy, updated_at: k.updatedAt.toISOString() })),
      })))
      .put('/kill-switches/:key', (c) => mutate(c, 'kill_switches.set', { destructive: true }, async (a, ctx) => {
        const input = parse(z.object({ engaged: z.boolean(), reason: z.string().trim().min(3).max(500) }), ctx.body);
        const record = await deps.killSwitches.set(decodeURIComponent(ctx.params['key']!), input.engaged, input.reason, { id: a.user.id, ipAddress: a.ip, userAgent: a.userAgent });
        return { key: record.key, engaged: record.enabled };
      }))

      // ---- User support (read-only lookup, sessions, revoke all) ----
      .get('/users', (c) => read(c, 'users.lookup', async (_a, ctx) => {
        const email = ctx.query['email'];
        if (!email) throw new ValidationError('Invalid request', ['email query parameter is required']);
        const user = await deps.users.findByEmail(email.trim().toLowerCase());
        if (!user) throw new NotFoundError('User');
        return userView(user);
      }))
      .get('/users/:id', (c) => read(c, 'users.view', async (_a, ctx) => {
        const user = await deps.users.findById(ctx.params['id']!);
        if (!user) throw new NotFoundError('User');
        return userView(user);
      }))
      .get('/users/:id/sessions', (c) => read(c, 'users.sessions', async (_a, ctx) => ({
        sessions: (await deps.sessions.list(ctx.params['id']!)).map((s) => ({
          handle: s.handle, class: s.sessionClass, device: s.state.core.device.label, ip_address: maskIp(s.state.core.ipAddress),
          created_at: s.createdAt.toISOString(), last_active_at: s.lastSeenAt.toISOString(), acr: s.authentication.acr,
        })),
      })))
      .post('/users/:id/sessions/revoke-all', (c) => mutate(c, 'users.revoke_all_sessions', { destructive: true }, async (_a, ctx) => {
        const userId = ctx.params['id']!;
        if (!(await deps.users.findById(userId))) throw new NotFoundError('User');
        const { handles } = await deps.sessions.revokeAll(userId, 'admin_revoked');
        const grants = await deps.revocation.revokeForUser(userId, 'admin_revoked');
        return { revoked_sessions: handles.length, revoked_grants: grants.length };
      }))

      // ---- Security reports ----
      .get('/security-reports', (c) => read(c, 'security_reports.list', async (_a, ctx) => {
        const status = ctx.query['status'] === 'reviewed' ? 'reviewed' : ctx.query['status'] === 'all' ? null : 'open';
        return { reports: await deps.queries.listSecurityReports(status, 200) };
      }))
      .post('/security-reports/:id/review', (c) => mutate(c, 'security_reports.review', { destructive: false }, async (a, ctx) => {
        const input = parse(z.object({ notes: z.string().trim().min(3).max(4000) }), ctx.body);
        if (!(await deps.queries.reviewSecurityReport(ctx.params['id']!, a.user.id, input.notes))) throw new NotFoundError('Open security report');
        return { reviewed: true };
      }))

      // ---- Support-channel recovery requests ----
      .get('/recovery-requests', (c) => read(c, 'recovery_requests.list', async (_a, ctx) => ({
        requests: await deps.queries.listRecoveryRequests({
          ...(ctx.query['channel'] && { channel: ctx.query['channel'] }),
          ...(ctx.query['status'] && { status: ctx.query['status'] }),
        }, 200),
      })))
      .post('/recovery-requests/:id/approve', (c) => mutate(c, 'recovery_requests.approve', { destructive: true }, async (a, ctx) => {
        // Mandatory record of HOW identity was verified (documented procedure).
        const input = parse(z.object({ verification_note: z.string().trim().min(20).max(4000) }), ctx.body);
        await deps.recovery.approveSupportRequest(ctx.params['id']!, input.verification_note, { ipAddress: a.ip, userAgent: a.userAgent, adminId: a.user.id });
        return { approved: true };
      }))
      .post('/recovery-requests/:id/reject', (c) => mutate(c, 'recovery_requests.reject', { destructive: true }, async (a, ctx) => {
        const input = parse(z.object({ note: z.string().trim().min(10).max(4000) }), ctx.body);
        await deps.recovery.rejectSupportRequest(ctx.params['id']!, input.note, { ipAddress: a.ip, userAgent: a.userAgent, adminId: a.user.id });
        return { rejected: true };
      }))

      // ---- Audit chain and dead letters ----
      .post('/audit/verify-chain', (c) => mutate(c, 'audit.verify_chain', { destructive: false }, async () => deps.auditChain.verify()))
      .get('/outbox/dead-letters', (c) => read(c, 'outbox.dead_letters', async (_a, ctx) => ({
        dead_letters: await deps.queries.listDeadLetters(ctx.query['kind'] ?? null, 200),
      })))
      .post('/outbox/dead-letters/:id/requeue', (c) => mutate(c, 'outbox.requeue', { destructive: true }, async (_a, ctx) => {
        if (!(await deps.queries.requeueDeadLetter(ctx.params['id']!))) throw new NotFoundError('Requeueable dead letter');
        return { requeued: true };
      })),
    );
}

function userView(user: User): Record<string, unknown> {
  // Read-only support view: no credential material.
  return {
    id: user.id, email: user.email, email_verified: user.emailVerified, name: `${user.firstName} ${user.lastName}`.trim(),
    status: user.status, is_active: user.isActive, credential_reset_required: user.credentialResetRequired,
    deletion_scheduled_at: user.deletionScheduledAt?.toISOString() ?? null, mfa_enabled: user.mfaEnabled,
    created_at: user.createdAt.toISOString(), last_login_at: user.lastLoginAt?.toISOString() ?? null,
  };
}
