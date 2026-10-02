/**
 * Private Interaction API (§17.3): `/internal/interaction/v1/*` on a
 * SEPARATE listener (INTERNAL_API_PORT) that is never routed publicly.
 *
 * Caller: the hosted web app only.
 * - Authentication: `Authorization: Bearer <INTERNAL_API_SECRET>` (rotatable
 *   key ring, constant-time comparison). mTLS may additionally be enforced
 *   at the network layer.
 * - The web app forwards the user's cookies, and the real client IP and
 *   User-Agent in `X-Aethirax-Client-IP` / `X-Aethirax-User-Agent`. Those
 *   headers are honoured ONLY after the internal secret authenticated the
 *   caller as the web app identity.
 * - Responses may carry `Set-Cookie` (session, CSRF, interaction binding)
 *   which the web app relays to the browser unchanged; both apps are served
 *   on the same origin, so `__Host-` cookies apply.
 * - Every form POST carries the interaction CSRF token; the backend
 *   verifies it (the web app only renders it).
 */
import Elysia from 'elysia';
import type { ZodType } from 'zod';
import {
  acceptTermsSchema,
  csrfOnlySchema,
  logoutConfirmSchema,
  mfaSchema,
  passkeyAssertionSchema,
  passkeyLoginSchema,
  newPasswordSchema,
  factorReviewSchema,
  recoveryEmailSchema,
  securityCodeSchema,
  passwordLoginSchema,
  passwordResetConfirmSchema,
  passwordResetRequestSchema,
  SOCIAL_PROVIDERS,
  type SocialStartResponse,
  signupSchema,
  startInteractionSchema,
  verifyCodeSchema,
  type InteractionResponse,
  type InteractionStep,
} from '@aethirax/contracts';
import { activeVerificationKeys, type KeyLike } from '../../../../shared/crypto/key-ring.js';
import { constantTimeEquals } from '../../../../shared/crypto/hash.js';
import { RateLimitError, UnauthorizedError, ValidationError } from '../../../../shared/errors/index.js';
import type { IRateLimiter } from '../../../../ports/outbound/index.js';
import { idempotent, requestHash } from '../../../platform/application/idempotent.js';
import type { IIdempotencyStore } from '../../../platform/ports/idempotency.port.js';
import { appendSetCookie } from '../../../../shared/http/set-cookie.js';
import { parseCookieHeader } from '../../../../shared/http/cookies.js';
import { createErrorHandlerPlugin, createRequestIdPlugin } from '../../../../adapters/inbound/http/middleware/error-handler.js';
import { createTracingPlugin } from '../../../../adapters/inbound/http/middleware/tracing.middleware.js';
import type { SessionCookies } from '../../../session/adapters/http/session-cookies.js';
import type { ValidateSessionCookieUseCase } from '../../../../application/use-cases/validate-session-cookie.use-case.js';
import type { InteractionService } from '../../application/interaction.service.js';
import type { FlowOutcome, RequestContext, SignInFlow } from '../../application/sign-in-flow.js';
import type { InteractionState } from '../../domain/interaction.js';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { LogoutService } from '../../application/logout.service.js';
import type { AccountRecoveryService } from '../../../recovery/application/account-recovery.service.js';
import type { SecurityReportService } from '../../../recovery/application/security-report.service.js';
import type { IClientRepository } from '../../ports/oidc.ports.js';
import type { OAuthAuthorizeUseCase } from '../../../../application/use-cases/oauth.use-cases.js';
import type { SocialProviderRegistry } from '../../../identity/application/social-provider-registry.js';
import type { ConfirmPasswordResetUseCase, RequestPasswordResetUseCase } from '../../../../application/use-cases/password.use-cases.js';
import type { IBotProtection } from '../../../platform/ports/bot-protection.port.js';
import { AuthError } from '../../../../shared/errors/index.js';

export const TRUSTED_CLIENT_IP_HEADER = 'x-aethirax-client-ip';
export const TRUSTED_USER_AGENT_HEADER = 'x-aethirax-user-agent';

export interface InteractionApiDeps {
  internalSecret: KeyLike;
  webAppIdentity: string;
  interactions: InteractionService;
  signIn: SignInFlow;
  cookies: SessionCookies;
  validateCookie: ValidateSessionCookieUseCase;
  interactionTtlSeconds: number;
  logout: LogoutService;
  clients: IClientRepository;
  lifecycle: {
    recovery: AccountRecoveryService;
    reports: SecurityReportService;
  };
  /** §14.2: per end-user IP (the trusted forwarded header). */
  rateLimiter: IRateLimiter;
  perIpPerMinute: number;
  /** §14.3: `Idempotency-Key` honoured on recovery start. */
  idempotency: IIdempotencyStore;
  /** Social sign-in inside interactions (§6.6). */
  social: { authorize: OAuthAuthorizeUseCase; providers: SocialProviderRegistry };
  /** Path A password reset by e-mail code (§10.1). */
  passwordReset: { request: RequestPasswordResetUseCase; confirm: ConfirmPasswordResetUseCase };
  bot?: IBotProtection;
  /** Mounts the account portal routes; receives the caller authentication check. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  accountPortal?: (authenticateCaller: (request: Request) => void) => Elysia<any>;
}

type Ctx = { request: Request; set: { headers: Record<string, unknown>; status?: number | string }; body: unknown; params: Record<string, string> };

function cookieValue(ctx: Ctx, name: string): string | null {
  return parseCookieHeader(ctx.request.headers.get('cookie'))[name] || null;
}

function parse<T>(schema: ZodType<T>, body: unknown): T {
  const result = schema.safeParse(body ?? {});
  if (!result.success) throw new ValidationError('Invalid request', result.error.issues.map((i) => i.message));
  return result.data;
}

export function createInteractionApi(deps: InteractionApiDeps) {
  const { cookies, interactions, signIn } = deps;

  function authenticate(request: Request): void {
    const header = request.headers.get('authorization') ?? '';
    const presented = header.startsWith('Bearer ') ? header.slice(7) : '';
    const ok = presented.length > 0 && activeVerificationKeys(deps.internalSecret).some((key) => constantTimeEquals(presented, key.secret));
    if (!ok) throw new UnauthorizedError('Internal API authentication failed.');
  }

  async function context(ctx: Ctx): Promise<RequestContext> {
    const ip = ctx.request.headers.get(TRUSTED_CLIENT_IP_HEADER)?.trim() ?? '';
    const userAgent = ctx.request.headers.get(TRUSTED_USER_AGENT_HEADER) ?? '';
    const raw = cookieValue(ctx, cookies.sessionCookieName);
    let currentSessionSecret: string | null = null;
    if (raw) {
      const validated = await deps.validateCookie.execute(raw).catch(() => null);
      if (validated?.valid && validated.secret) currentSessionSecret = validated.secret;
    }
    return { ipAddress: ip || 'unknown', userAgent: userAgent.slice(0, 512), currentSessionSecret };
  }

  function bindingSecret(ctx: Ctx): string | null {
    return cookieValue(ctx, cookies.interactionCookieName);
  }

  function setBindingCookie(ctx: Ctx, secret: string, maxAge: number): void {
    appendSetCookie(ctx.set, cookies.hostedCookie(cookies.interactionCookieName, secret, { httpOnly: true, maxAge }));
  }

  async function respond(ctx: Ctx, state: InteractionState, outcome: FlowOutcome): Promise<InteractionResponse> {
    if (outcome.kind === 'complete') {
      // An admin-class session gets its own cookie and leaves the SSO session untouched.
      if (outcome.session.sessionClass === 'admin') cookies.issueAdmin(ctx.set, outcome.session.sessionSecret);
      else await cookies.issue(ctx.set, outcome.session, { legacy: false });
    }
    // A redirect ends the interaction (completion, or an OAuth error to the client).
    if (outcome.step.type === 'redirect') setBindingCookie(ctx, '', 0);
    return view(state, outcome.step);
  }

  async function view(state: InteractionState, step: InteractionStep): Promise<InteractionResponse> {
    const client = state.clientId ? await deps.clients.findByClientId(state.clientId) : null;
    return {
      interaction_id: state.id,
      step,
      csrf_token: interactions.csrfToken(state),
      client: client ? {
        client_id: client.clientId,
        branding: client.branding ?? { display_name: client.name, logo_url: null, primary_color: null, accent_color: null },
      } : null,
    };
  }

  async function withInteraction(ctx: Ctx, schema: ZodType<{ csrf_token: string }> | null, run: (state: InteractionState, rc: RequestContext) => Promise<FlowOutcome>): Promise<InteractionResponse> {
    const state = await interactions.load(ctx.params['id']!, bindingSecret(ctx));
    if (schema) interactions.assertCsrf(state, parse(schema, ctx.body).csrf_token);
    const rc = await context(ctx);
    return respond(ctx, state, await run(state, rc));
  }

  return new Elysia({ name: 'interaction-api' })
    .use(createTracingPlugin())
    .use(createRequestIdPlugin())
    .use(createErrorHandlerPlugin())
    .onBeforeHandle(async ({ request }) => {
      authenticate(request);
      const ip = request.headers.get(TRUSTED_CLIENT_IP_HEADER)?.trim() || 'unknown';
      const result = await deps.rateLimiter.check(`interaction:ip:${ip}`, deps.perIpPerMinute, 60_000);
      if (!result.allowed) throw new RateLimitError('Too many requests. Please slow down.');
    })
    .group('/internal/interaction/v1', (app) => app
      .post('/interactions', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(startInteractionSchema, ctx.body);
        const { state, bindingSecret: secret } = await interactions.start({
          purpose: input.purpose,
          clientId: input.client_id ?? null,
          returnTo: input.return_to ?? null,
        });
        setBindingCookie(ctx, secret, deps.interactionTtlSeconds);
        if (state.purpose === 'recovery') return view(state, deps.lifecycle.recovery.view(state));
        const rc = await context(ctx);
        return respond(ctx, state, await signIn.advance(state, rc));
      })
      .get('/interactions/:id', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const state = await interactions.load(ctx.params['id']!, bindingSecret(ctx));
        if (state.purpose === 'logout') {
          const client = await deps.logout.clientFor(state);
          return view(state, { type: 'show_logout_confirmation', client_name: client ? (client.branding?.display_name ?? client.name) : null });
        }
        if (state.purpose === 'recovery') return view(state, deps.lifecycle.recovery.view(state));
        const rc = await context(ctx);
        // Re-evaluates the flow (a step may have been completed elsewhere, e.g.
        // the e-mail verified in another tab) and completes it when possible.
        return respond(ctx, state, await signIn.advance(state, rc));
      })
      .get('/interactions/:id/signup', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const state = await interactions.load(ctx.params['id']!, bindingSecret(ctx));
        return view(state, await signIn.signupStep(state, await context(ctx)));
      })
      .post('/interactions/:id/logout', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(logoutConfirmSchema, ctx.body);
        const state = await interactions.load(ctx.params['id']!, bindingSecret(ctx));
        interactions.assertCsrf(state, input.csrf_token);
        const rc = await context(ctx);
        const location = await deps.logout.confirm(state, input.all_apps, rc);
        cookies.clearAll(ctx.set);
        setBindingCookie(ctx, '', 0);
        return view(state, { type: 'redirect', location });
      })
      .post('/interactions/:id/login/password', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(passwordLoginSchema, ctx.body);
        return withInteraction(ctx, passwordLoginSchema, (state, rc) =>
          signIn.passwordLogin(state, { email: input.email, password: input.password, rememberMe: input.remember_me, ...(input.turnstile_token && { turnstileToken: input.turnstile_token }) }, rc));
      })
      // Social sign-in: the web app sends the browser to `redirect_to`; the
      // provider returns to the shared callback, which resumes this interaction.
      .post('/interactions/:id/social/:provider', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const provider = ctx.params['provider'] ?? '';
        if (!(SOCIAL_PROVIDERS as readonly string[]).includes(provider)) throw new AuthError('Unsupported sign-in provider.', 'OAUTH_PROVIDER_UNSUPPORTED', 400);
        const state = await interactions.load(ctx.params['id']!, bindingSecret(ctx));
        interactions.assertCsrf(state, parse(csrfOnlySchema, ctx.body).csrf_token);
        await deps.social.providers.resolveEnabled(provider);
        const { authUrl } = await deps.social.authorize.execute({ provider: provider as (typeof SOCIAL_PROVIDERS)[number], interactionId: state.id });
        const response: SocialStartResponse = { interaction_id: state.id, redirect_to: authUrl };
        return response;
      })
      .post('/interactions/:id/link/cancel', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        return withInteraction(ctx, csrfOnlySchema, (state, rc) => signIn.cancelPendingLink(state, rc));
      })
      .post('/interactions/:id/passkey/options', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const state = await interactions.load(ctx.params['id']!, bindingSecret(ctx));
        interactions.assertCsrf(state, parse(csrfOnlySchema, ctx.body).csrf_token);
        return { interaction_id: state.id, options: await signIn.passkeyOptions(state) };
      })
      .post('/interactions/:id/login/passkey', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(passkeyLoginSchema, ctx.body);
        return withInteraction(ctx, passkeyLoginSchema, (state, rc) =>
          signIn.passkeyLogin(state, input.response as unknown as AuthenticationResponseJSON, input.remember_me, rc));
      })
      .post('/interactions/:id/mfa/passkey', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(passkeyAssertionSchema, ctx.body);
        return withInteraction(ctx, passkeyAssertionSchema, (state, rc) =>
          signIn.passkeySecondFactor(state, input.response as unknown as AuthenticationResponseJSON, rc));
      })
      // ---- Account lifecycle (§10) ----
      .post('/interactions/:id/restore', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        return withInteraction(ctx, csrfOnlySchema, (state, rc) => signIn.restoreAccount(state, rc));
      })
      .post('/interactions/:id/password', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(newPasswordSchema, ctx.body);
        return withInteraction(ctx, newPasswordSchema, (state, rc) => signIn.setNewPassword(state, input.new_password, rc));
      })
      .post('/interactions/:id/factors/review', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(factorReviewSchema, ctx.body);
        return withInteraction(ctx, factorReviewSchema, (state, rc) =>
          signIn.reviewFactors(state, { removePasskeyIds: input.remove_passkey_ids, removeTotp: input.remove_totp }, rc));
      })
      .post('/interactions/:id/recovery/email', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(recoveryEmailSchema, ctx.body);
        const result = await idempotent(deps.idempotency, {
          scope: `interaction:recovery-start:${ctx.params['id']}`,
          key: ctx.request.headers.get('idempotency-key'),
          hash: requestHash({ email: input.email.toLowerCase() }),
        }, async () => ({ status: 200, body: await withInteraction(ctx, recoveryEmailSchema, (state, rc) => deps.lifecycle.recovery.start(state, input.email, rc, input.turnstile_token)) }));
        return result.body;
      })
      .post('/interactions/:id/recovery/verify', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(verifyCodeSchema, ctx.body);
        return withInteraction(ctx, verifyCodeSchema, (state, rc) => deps.lifecycle.recovery.verifyPrimary(state, input.code, rc));
      })
      .post('/interactions/:id/recovery/verify-recovery-email', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(verifyCodeSchema, ctx.body);
        return withInteraction(ctx, verifyCodeSchema, (state, rc) => deps.lifecycle.recovery.verifyRecoveryEmail(state, input.code, rc));
      })
      .post('/interactions/:id/recovery/complete', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(newPasswordSchema, ctx.body);
        return withInteraction(ctx, newPasswordSchema, (state, rc) => deps.lifecycle.recovery.complete(state, input.new_password, rc));
      })
      // §11.4 deep links into the hosted account pages: `return_to` is kept
      // only on an exact match with the client's registered return URLs.
      .get('/clients/:client_id/return-target', async ({ params, query }) => {
        const client = await deps.clients.findByClientId(params['client_id'] ?? '');
        if (!client || client.status !== 'active') return { client: null, return_to: null };
        const requested = typeof query['return_to'] === 'string' ? query['return_to'] : null;
        return {
          client: { client_id: client.clientId, branding: client.branding ?? { display_name: client.name, logo_url: null, primary_color: null, accent_color: null } },
          return_to: requested && client.returnUrls.includes(requested) ? requested : null,
        };
      })
      // Code-based flows from notification e-mails (no interaction, no session).
      .post('/security/report', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(securityCodeSchema, ctx.body);
        await deps.lifecycle.reports.report(input.email, input.code, await context(ctx), input.turnstile_token);
        cookies.clearAll(ctx.set);
        return { success: true };
      })
      .post('/security/email-revert', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(securityCodeSchema, ctx.body);
        await deps.lifecycle.reports.revertEmailChange(input.email, input.code, await context(ctx));
        cookies.clearAll(ctx.set);
        return { success: true };
      })
      // Path A (§10.1): both answers are generic (no account enumeration).
      .post('/password-reset/request', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(passwordResetRequestSchema, ctx.body);
        const rc = await context(ctx);
        await deps.bot?.guard('password_reset', { ip: rc.ipAddress, account: input.email, token: input.turnstile_token ?? null });
        await deps.passwordReset.request.execute({ email: input.email, ipAddress: rc.ipAddress, userAgent: rc.userAgent });
        return { success: true };
      })
      .post('/password-reset/confirm', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(passwordResetConfirmSchema, ctx.body);
        const rc = await context(ctx);
        await deps.passwordReset.confirm.execute({ email: input.email, otp: input.code, newPassword: input.new_password, ipAddress: rc.ipAddress, userAgent: rc.userAgent });
        return { success: true };
      })
      .post('/recovery/cancel', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(securityCodeSchema, ctx.body);
        await deps.lifecycle.recovery.cancelWithCode(input.email, input.code, await context(ctx));
        return { success: true };
      })
      .post('/interactions/:id/signup', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(signupSchema, ctx.body);
        return withInteraction(ctx, signupSchema, (state, rc) => signIn.signup(state, {
          email: input.email,
          password: input.password,
          firstName: input.first_name,
          lastName: input.last_name,
          acceptedDocumentIds: input.accepted_document_ids,
          rememberMe: input.remember_me,
          ...(input.turnstile_token && { turnstileToken: input.turnstile_token }),
        }, rc));
      })
      .post('/interactions/:id/verify-email', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(verifyCodeSchema, ctx.body);
        return withInteraction(ctx, verifyCodeSchema, (state, rc) => signIn.verifyEmail(state, input.code, rc));
      })
      .post('/interactions/:id/verify-email/resend', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(csrfOnlySchema, ctx.body);
        return withInteraction(ctx, csrfOnlySchema, (state, rc) => signIn.resendEmailCode(state, rc, input.turnstile_token));
      })
      .post('/interactions/:id/mfa', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(mfaSchema, ctx.body);
        return withInteraction(ctx, mfaSchema, (state, rc) => signIn.secondFactor(state, { method: input.method, code: input.code }, rc));
      })
      .post('/interactions/:id/terms', ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const input = parse(acceptTermsSchema, ctx.body);
        return withInteraction(ctx, acceptTermsSchema, (state, rc) => signIn.acceptTerms(state, input.document_ids, rc));
      })
      .delete('/interactions/:id', async ({ request, body, params, set }) => {
        const ctx = { request, body, params, set } as unknown as Ctx;
        const state = await interactions.load(ctx.params['id']!, bindingSecret(ctx));
        interactions.assertCsrf(state, parse(csrfOnlySchema, ctx.body).csrf_token);
        await interactions.finish(state.id);
        setBindingCookie(ctx, '', 0);
        return { success: true };
      }),
    )
    // Account portal (`/internal/interaction/v1/account/*`), same caller authentication.
    .use(deps.accountPortal ? deps.accountPortal(authenticate) : new Elysia({ name: 'account-portal-disabled' }))
    .all('*', ({ set }) => {
      set.status = 404;
      return { success: false, error: { code: 'NOT_FOUND', message: 'Route not found' } };
    });
}
