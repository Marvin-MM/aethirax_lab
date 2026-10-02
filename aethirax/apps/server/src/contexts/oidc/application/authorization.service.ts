/**
 * Authorization endpoint logic (§8.4, §8.5, §8.10).
 *
 *   /oauth/authorize ─▶ validate (client + redirect first: never redirect to
 *                       an unvalidated URI)
 *                    ─▶ SSO session valid and nothing else needed? → code
 *                    ─▶ otherwise an interaction (hosted UI) that resumes
 *                       here on completion → code
 *
 * - prompt=none never shows UI: login_required / interaction_required /
 *   unmet_authentication_requirements are returned to the client.
 * - prompt=login and an exceeded max_age force re-authentication.
 * - acr_values=aal2 (or the client's default_acr) on an AAL1 session steps
 *   it up; with no second factor enrolled → unmet_authentication_requirements.
 * - An unverified e-mail, a material legal change or a pending credential
 *   reset are handled in the interaction before any code is issued.
 * - First-party clients: no consent screen; the grant is recorded implicitly.
 * - Codes: 256-bit, stored hashed in Redis for 60 s, single use, bound to
 *   client, redirect_uri, PKCE challenge, nonce, sid, acr/amr/auth_time,
 *   scopes and resource.
 */
import type { OAuthClient } from '../domain/client.js';
import { requiresAal2, validateAuthorizationRequest, type AuthorizationRequest } from '../domain/authorization-request.js';
import type { IAuthorizationCodeStore, IClientRepository, IGrantRepository, ITokenSigner } from '../ports/oidc.ports.js';
import type { InteractionService } from './interaction.service.js';
import type { SignInFlow, RequestContext } from './sign-in-flow.js';
import type { InteractionState } from '../domain/interaction.js';
import type { SessionService } from '../../session/application/session.service.js';
import type { SsoSession } from '../../session/domain/sso-session.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import { ACR_AAL2 } from '../../credential/domain/assurance.js';
import type { IAuditLogRepository, IUserRepository } from '../../../ports/outbound/index.js';
import { AuthError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import { randomToken, sha256 } from './token-issuer.js';
import type { IFeatureGate } from '../../platform/ports/feature-gate.port.js';

export type AuthorizeOutcome =
  | { kind: 'error_page'; error: string; description: string }
  | { kind: 'redirect'; location: string; interactionCookie?: { secret: string; maxAgeSeconds: number } };

export interface AuthorizationConfig {
  issuer: string;
  accountApiResource: string | null;
  /** OIDC_CONFORMANCE_CLIENT_IDS (never in production). */
  relaxedClientIds?: readonly string[];
  codeTtlSeconds: number;
  interactionTtlSeconds: number;
  /** Hosted UI route for an interaction, e.g. `${PUBLIC_ORIGIN}/login?interaction=…`. */
  interactionUrl: (state: InteractionState) => string;
}

interface StoredAuthorization {
  request: AuthorizationRequest;
  clientInternalId: string;
}

export class AuthorizationService {
  constructor(
    private readonly deps: {
      clients: IClientRepository;
      users: IUserRepository;
      sessions: SessionService;
      interactions: InteractionService;
      signIn: SignInFlow;
      grants: IGrantRepository;
      codes: IAuthorizationCodeStore;
      signer: ITokenSigner;
      notifier: ISecurityNotifier;
      audit: IAuditLogRepository;
      config: AuthorizationConfig;
      /** Kill switch `client:<id>` (§14.5). */
      features?: IFeatureGate;
    },
  ) {}

  async authorize(params: URLSearchParams, browser: RequestContext): Promise<AuthorizeOutcome> {
    const clientId = params.get('client_id');
    const client = clientId ? await this.deps.clients.findByClientId(clientId) : null;
    const validation = validateAuthorizationRequest(params, client, { accountApiResource: this.deps.config.accountApiResource, relaxedClientIds: this.deps.config.relaxedClientIds ?? [] });
    if (!validation.ok) {
      const failure = validation.failure;
      if (failure.kind === 'page') return { kind: 'error_page', error: failure.error, description: failure.description };
      return { kind: 'redirect', location: this.errorRedirect(failure.redirectUri, failure.state, failure.error, failure.description) };
    }
    const { request } = validation;
    const oauthClient = validation.client;
    const fail = (error: string, description: string): AuthorizeOutcome =>
      ({ kind: 'redirect', location: this.errorRedirect(request.redirectUri, request.state, error, description) });
    if (this.deps.features && !(await this.deps.features.isAvailable(`client:${oauthClient.clientId}`))) {
      return fail('temporarily_unavailable', 'This application is temporarily unavailable.');
    }

    // ---- Current SSO session (and id_token_hint consistency) ----
    let session = await this.currentSession(browser.currentSessionSecret);
    if (session && request.idTokenHint) {
      const hintSub = await this.hintSubject(request.idTokenHint, oauthClient.clientId);
      if (hintSub !== session.userId) session = null;
    }

    const now = Date.now();
    const authTime = session?.authentication.authTime.getTime() ?? 0;
    const maxAgeExceeded = request.maxAge !== null && session !== null && now - authTime > request.maxAge * 1000;
    const needsLogin = !session || request.prompt.login || maxAgeExceeded;

    const requirements: InteractionState['requirements'] = {
      acr: requiresAal2(request, oauthClient) ? ACR_AAL2 : null,
      maxAgeSeconds: request.maxAge,
      forceLogin: request.prompt.login,
    };

    if (request.prompt.none) {
      if (needsLogin) return fail('login_required', 'User authentication is required.');
      try {
        const step = await this.deps.signIn.nextStep(this.syntheticState(session!, oauthClient, requirements), browser);
        if (step) return fail('interaction_required', 'User interaction is required.');
      } catch (err) {
        return this.mapFlowError(err, fail);
      }
      return { kind: 'redirect', location: await this.issueCode(request, oauthClient, session!) };
    }

    if (!needsLogin) {
      try {
        const step = await this.deps.signIn.nextStep(this.syntheticState(session!, oauthClient, requirements), browser);
        if (!step) return { kind: 'redirect', location: await this.issueCode(request, oauthClient, session!) };
      } catch (err) {
        return this.mapFlowError(err, fail);
      }
    }

    // ---- Interaction (hosted UI) ----
    const reuseSubject = session && !needsLogin;
    const { state, bindingSecret } = await this.deps.interactions.start({
      purpose: 'authorize',
      clientId: oauthClient.clientId,
      authorization: { request, clientInternalId: oauthClient.id } satisfies StoredAuthorization as unknown as Record<string, unknown>,
      requirements,
      sessionHandle: session?.handle ?? null,
      subject: reuseSubject ? { userId: session!.userId, email: session!.email } : null,
      inheritedFactors: reuseSubject ? session!.authentication.toData().events : [],
    });
    return {
      kind: 'redirect',
      location: this.deps.config.interactionUrl(state),
      interactionCookie: { secret: bindingSecret, maxAgeSeconds: this.deps.config.interactionTtlSeconds },
    };
  }

  /**
   * Completion handler for `authorize` interactions (installed on the
   * sign-in flow): issues the code for the stored request.
   */
  async completeInteraction(state: InteractionState, sessionHandle: string): Promise<string> {
    const stored = state.authorization as unknown as StoredAuthorization | null;
    if (!stored) throw new AuthError('Missing authorization request.', 'INTERACTION_STEP_INVALID', 409);
    const client = await this.deps.clients.findById(stored.clientInternalId);
    if (!client || client.status !== 'active') throw new AuthError('The application is no longer available.', 'FORBIDDEN', 403);
    const session = await this.deps.sessions.findByHandle(sessionHandle);
    if (!session) throw new AuthError('Your session ended. Please sign in again.', 'SESSION_NOT_FOUND', 401);
    return this.issueCode(stored.request, client, session);
  }

  /** Error redirect for a completed-but-refused interaction (e.g. unmet AAL2). */
  errorRedirectFor(state: InteractionState, error: string, description: string): string | null {
    const stored = state.authorization as unknown as StoredAuthorization | null;
    return stored ? this.errorRedirect(stored.request.redirectUri, stored.request.state, error, description) : null;
  }

  // ---------------------------------------------------------------------------
  private async issueCode(request: AuthorizationRequest, client: OAuthClient, session: SsoSession): Promise<string> {
    const authn = session.authentication;
    const grant = await this.deps.grants.create({
      userId: session.userId,
      clientInternalId: client.id,
      ssoSessionHandle: session.handle,
      scopes: request.scopes,
      resources: request.resource ? [request.resource] : [],
      acr: authn.acr,
      amr: authn.amr,
      authTime: authn.authTime,
    });

    const code = randomToken();
    await this.deps.codes.save(sha256(code), {
      grantId: grant.id,
      userId: session.userId,
      clientId: client.clientId,
      redirectUri: request.redirectUri,
      codeChallenge: request.codeChallenge,
      nonce: request.nonce,
      sid: session.handle,
      acr: authn.acr,
      amr: authn.amr,
      authTime: authn.authTime.getTime(),
      scopes: request.scopes,
      resource: request.resource,
    }, this.deps.config.codeTtlSeconds);

    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId: session.userId,
      eventType: AuditEventType.OAUTH_AUTHORIZATION_GRANTED,
      ipAddress: 'oidc',
      userAgent: 'oidc',
      metadata: { clientId: client.clientId, grantId: grant.id, acr: authn.acr, scopes: request.scopes },
    });
    if (!(await this.deps.grants.existsForUserAndClient(session.userId, client.id, grant.id))) {
      await this.deps.notifier.notify({
        type: 'new_app_authorized',
        userId: session.userId,
        recipients: [session.email],
        occurredAt: new Date(),
        eventId: grant.id,
        details: { clientName: client.branding?.display_name ?? client.name },
      });
    }

    const url = new URL(request.redirectUri);
    url.searchParams.set('code', code);
    url.searchParams.set('state', request.state);
    url.searchParams.set('iss', this.deps.config.issuer); // RFC 9207
    return url.toString();
  }

  private async currentSession(secret: string | null): Promise<SsoSession | null> {
    if (!secret) return null;
    const result = await this.deps.sessions.validate(secret);
    if (!result.valid) return null;
    const user = await this.deps.users.findById(result.session.userId);
    if (!user || !user.isActive || user.status !== 'active') return null;
    return result.session;
  }

  private async hintSubject(idTokenHint: string, clientId: string): Promise<string | null> {
    try {
      const claims = await this.deps.signer.verify(idTokenHint, { audience: clientId, allowExpired: true });
      return typeof claims['sub'] === 'string' ? claims['sub'] : null;
    } catch {
      return null;
    }
  }

  private syntheticState(session: SsoSession, client: OAuthClient, requirements: InteractionState['requirements']): InteractionState {
    const now = new Date().toISOString();
    return {
      id: 'evaluation',
      bindingHash: '',
      purpose: 'authorize',
      createdAt: now,
      expiresAt: now,
      clientId: client.clientId,
      returnTo: null,
      authorization: null,
      requirements,
      rememberMe: session.sessionClass === 'remembered',
      subject: { userId: session.userId, email: session.email },
      factors: [],
      inheritedFactors: session.authentication.toData().events,
      sessionHandle: session.handle,
      // Evaluation must not send e-mail; the real interaction will.
      emailCodeSent: true,
    };
  }

  private mapFlowError(err: unknown, fail: (error: string, description: string) => AuthorizeOutcome): AuthorizeOutcome {
    if (err instanceof AuthError && err.code === 'UNMET_AUTHENTICATION_REQUIREMENTS') {
      return fail('unmet_authentication_requirements', 'The requested authentication level cannot be met for this account.');
    }
    if (err instanceof AuthError && err.code === 'INVALID_CREDENTIALS') return fail('login_required', 'User authentication is required.');
    throw err;
  }

  private errorRedirect(redirectUri: string, state: string | null, error: string, description: string): string {
    const url = new URL(redirectUri);
    url.searchParams.set('error', error);
    url.searchParams.set('error_description', description);
    if (state) url.searchParams.set('state', state);
    url.searchParams.set('iss', this.deps.config.issuer);
    return url.toString();
  }
}
