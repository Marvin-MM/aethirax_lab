/**
 * OAuth 2.0 + PKCE use cases (Priority 12: hardened).
 * Manual implementation — no Passport.js or abstraction libraries.
 *
 * authorize: Generates PKCE code verifier/challenge (+ nonce for Google),
 *            stores state in Redis, returns auth URL.
 * callback:  Validates state, exchanges code, resolves the user first by
 *            (provider, provider_user_id), then by a provider-verified email
 *            for first-time OAuth sign-in. Provider emails must be verified
 *            before creating or auto-linking a platform account.
 * link:      Explicit, authenticated, step-up-gated linking of a new
 *            provider to the current account (POST /oauth/:provider/link).
 */
import type {
  IUserRepository,
  IOAuthAccountRepository,
  IAuditLogRepository,
  ICacheStore,
  IOAuthProvider,
  IPreAuthTokenStore,
  OAuthUserProfile,
} from '../../ports/outbound/index.js';
import {
  AuthError,
  NotFoundError,
  ConflictError,
} from '../../shared/errors/index.js';
import { AuditEventType, type OAuthProvider } from '../../shared/types/index.js';
import { OAUTH_STATE_KEY_PREFIX } from '../../shared/constants.js';
import { bestEffort } from '../shared/best-effort.js';
import type { SessionService } from '../../contexts/session/application/session.service.js';
import type { RbacService } from '../services/rbac.service.js';
import { PRE_AUTH_TOKEN_TTL_SECONDS } from '../../shared/constants.js';
import type { ISecondFactorInventory } from '../../contexts/credential/ports/second-factor-inventory.port.js';
import { assertLegacySecondStepPossible } from '../../contexts/credential/application/legacy-second-factor-guard.js';

interface OAuthStateData {
  codeVerifier: string;
  provider: OAuthProvider;
  /** `interaction`: hosted sign-in (§6.6); the identity is resolved by the interaction, not here. */
  flowType: 'login' | 'link' | 'step_up' | 'interaction';
  createdAt: string;
  nonce?: string;
  redirectMetadata?: Record<string, string>;
  /** Present only for the explicit-link flow — see LinkOAuthAccountUseCase / link callback handling below. */
  linkUserId?: string;
  /** Present only when OAuth is being used as a fresh re-authentication step-up. */
  stepUpUserId?: string;
  /** Present only for hosted sign-in: the interaction the identity belongs to. */
  interactionId?: string;
}

/** Hosted sign-in callback: the verified identity, for the interaction to resolve. */
export interface OAuthInteractionResult {
  kind: 'interaction';
  interactionId: string;
  provider: OAuthProvider;
  profile: OAuthUserProfile;
}

export type OAuthCallbackResult = (
  | { sessionSecret: string; sessionHandle: string; isNewUser: boolean; linked: false; stepUp: false }
  | { sessionSecret: null; sessionHandle: null; isNewUser: boolean; linked: false; stepUp: false; mfaRequired: true; preAuthToken: string }
  | { sessionSecret: null; sessionHandle: null; isNewUser: false; linked: true; stepUp: false }
  | { sessionSecret: null; sessionHandle: null; isNewUser: false; linked: false; stepUp: true }
) & { returnTo?: string };

// ---------------------------------------------------------------------------
// OAuth Authorize (login flow)
// ---------------------------------------------------------------------------
export class OAuthAuthorizeUseCase {
  constructor(
    private readonly cacheStore: ICacheStore,
    private readonly providerFactory: (provider: OAuthProvider) => IOAuthProvider,
  ) {}

  async execute(params: {
    provider: OAuthProvider;
    redirectMetadata?: Record<string, string>;
    /** Set only by the authenticated /oauth/:provider/link route. */
    linkUserId?: string;
    /** Set only by the authenticated /oauth/:provider/step-up route. */
    stepUpUserId?: string;
    /** Set only by the Interaction API (hosted sign-in). */
    interactionId?: string;
  }): Promise<{ authUrl: string; state: string }> {
    if ([params.linkUserId, params.stepUpUserId, params.interactionId].filter(Boolean).length > 1) {
      throw new AuthError('OAuth authorization can only start one flow at a time.', 'VALIDATION_ERROR', 400);
    }

    const oauthProvider = this.providerFactory(params.provider);

    const { codeVerifier, state, authUrl, nonce } =
      await oauthProvider.generateAuthorizationParams(params.redirectMetadata);

    const stateData: OAuthStateData = {
      codeVerifier,
      provider: params.provider,
      flowType: params.interactionId ? 'interaction' : params.stepUpUserId ? 'step_up' : params.linkUserId ? 'link' : 'login',
      createdAt: new Date().toISOString(),
      ...(nonce !== undefined && { nonce }),
      ...(params.redirectMetadata !== undefined && { redirectMetadata: params.redirectMetadata }),
      ...(params.linkUserId !== undefined && { linkUserId: params.linkUserId }),
      ...(params.stepUpUserId !== undefined && { stepUpUserId: params.stepUpUserId }),
      ...(params.interactionId !== undefined && { interactionId: params.interactionId }),
    };
    await this.cacheStore.set(
      `${OAUTH_STATE_KEY_PREFIX}:${state}`,
      JSON.stringify(stateData),
      600, // 10 minutes
    );

    return { authUrl, state };
  }
}

// ---------------------------------------------------------------------------
// OAuth Callback — handles both login and explicit-link completion
// ---------------------------------------------------------------------------
export class OAuthCallbackUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly oauthAccountRepo: IOAuthAccountRepository,
    private readonly sessions: SessionService,
    private readonly auditRepo: IAuditLogRepository,
    private readonly cacheStore: ICacheStore,
    private readonly providerFactory: (provider: OAuthProvider) => IOAuthProvider,
    private readonly preAuthTokenStore?: IPreAuthTokenStore,
    private readonly rbac?: RbacService,
    private readonly secondFactors?: ISecondFactorInventory,
  ) {}

  /**
   * The provider returned an error (e.g. the user cancelled): the state is
   * consumed, and a hosted sign-in learns which interaction to resume.
   */
  async abandon(provider: OAuthProvider, state: string): Promise<{ interactionId: string | null }> {
    const stateKey = `${OAUTH_STATE_KEY_PREFIX}:${state}`;
    const stateJson = this.cacheStore.getDel ? await this.cacheStore.getDel(stateKey) : await this.cacheStore.get(stateKey);
    if (!this.cacheStore.getDel) await this.cacheStore.del(stateKey);
    if (!stateJson) return { interactionId: null };
    const stateData = JSON.parse(stateJson) as OAuthStateData;
    return { interactionId: stateData.provider === provider && stateData.flowType === 'interaction' ? stateData.interactionId ?? null : null };
  }

  async execute(params: {
    provider: OAuthProvider;
    code: string;
    state: string;
    userAgent: string;
    ipAddress: string;
    currentUserId?: string;
    /** Public handle of the caller's current session (link/step-up flows). */
    currentSessionHandle?: string;
    /** Secret of the caller's current session, rotated out on a new sign-in. */
    currentSessionSecret?: string | null;
    /** False while the legacy direct-auth API is off: only hosted (interaction) flows may complete. */
    legacyFlowsAllowed?: boolean;
  }): Promise<OAuthCallbackResult | OAuthInteractionResult> {
    // 1. Validate state (CSRF protection) — one-time use, deleted immediately.
    const stateKey = `${OAUTH_STATE_KEY_PREFIX}:${params.state}`;
    const stateJson = this.cacheStore.getDel
      ? await this.cacheStore.getDel(stateKey)
      : await this.cacheStore.get(stateKey);
    if (!stateJson) {
      throw new AuthError('Invalid or expired OAuth state. Please try again.', 'OAUTH_STATE_INVALID', 400);
    }
    if (!this.cacheStore.getDel) await this.cacheStore.del(stateKey);

    const stateData = JSON.parse(stateJson) as OAuthStateData;

    if (stateData.provider !== params.provider) {
      throw new AuthError('OAuth provider mismatch.', 'OAUTH_STATE_INVALID', 400);
    }
    if (stateData.flowType !== 'interaction' && params.legacyFlowsAllowed === false) {
      throw new AuthError('This sign-in API has been retired. Use the Aethirax OpenID Connect flow.', 'FEATURE_DISABLED', 410);
    }

    // 2. Exchange code for tokens (Google: this also fully verifies the ID
    // token — signature, iss, aud, exp, and the nonce we sent — internally).
    const oauthProvider = this.providerFactory(params.provider);
    const tokens = await oauthProvider.exchangeCode(params.code, stateData.codeVerifier, stateData.nonce);

    // 3. Resolve profile. Google: already-verified claims from the ID
    // token. GitHub: verified primary email via /user/emails. Provider
    // tokens are used only up to this point and then discarded — never
    // persisted (Priority 12).
    const profile = tokens.verifiedIdTokenProfile ?? (await oauthProvider.getUserProfile(tokens.accessToken));

    if (stateData.flowType === 'interaction') {
      if (!stateData.interactionId) throw new AuthError('Invalid or expired OAuth state. Please try again.', 'OAUTH_STATE_INVALID', 400);
      return { kind: 'interaction', interactionId: stateData.interactionId, provider: params.provider, profile };
    }
    if (stateData.stepUpUserId || stateData.flowType === 'step_up') {
      if (!stateData.stepUpUserId || params.currentUserId !== stateData.stepUpUserId || !params.currentSessionHandle) {
        throw new AuthError('OAuth step-up flow must be completed by the initiating authenticated user.', 'OAUTH_STATE_INVALID', 400);
      }
      const result = await this.completeStepUp(stateData.stepUpUserId, params.currentSessionHandle, params, profile);
      return { ...result, ...(stateData.redirectMetadata?.['returnTo'] && { returnTo: stateData.redirectMetadata['returnTo'] }) };
    }

    if (stateData.linkUserId || stateData.flowType === 'link') {
      if (!stateData.linkUserId || params.currentUserId !== stateData.linkUserId) {
        throw new AuthError('OAuth link flow must be completed by the initiating authenticated user.', 'OAUTH_STATE_INVALID', 400);
      }
      const result = await this.completeLink(stateData.linkUserId, params, profile);
      return { ...result, ...(stateData.redirectMetadata?.['returnTo'] && { returnTo: stateData.redirectMetadata['returnTo'] }) };
    }

    if (stateData.flowType !== 'login') {
      throw new AuthError('OAuth flow type mismatch.', 'OAUTH_STATE_INVALID', 400);
    }

    const result = await this.completeLogin(params, profile);
    return { ...result, ...(stateData.redirectMetadata?.['returnTo'] && { returnTo: stateData.redirectMetadata['returnTo'] }) };
  }

  // -------------------------------------------------------------------------
  // Login: resolve first by (provider, provider_user_id). If this is the
  // user's first OAuth login but the verified email matches an existing
  // account, require explicit authenticated linking. Never merge by email.
  // -------------------------------------------------------------------------
  private async completeLogin(
    params: { provider: OAuthProvider; userAgent: string; ipAddress: string; currentSessionSecret?: string | null },
    profile: Awaited<ReturnType<IOAuthProvider['getUserProfile']>>,
  ): Promise<OAuthCallbackResult> {
    const existingLink = await this.oauthAccountRepo.findByProvider(params.provider, profile.providerUserId);

    let user;
    let isNewUser = false;

    if (existingLink) {
      user = await this.userRepo.findById(existingLink.userId);
      if (!user) throw new NotFoundError('User');
    } else {
      // Brand-new link. Requires a provider-verified email before either
      // creating a new user or attaching this provider to an existing one.
      if (!profile.emailVerified) {
        throw new AuthError(
          'Your provider account email is not verified. Please verify your email with the provider, or sign up directly and verify your email through this service.',
          'OAUTH_EMAIL_NOT_VERIFIED',
          400,
        );
      }

      const normalizedEmail = profile.email.toLowerCase();
      const emailOwner = await this.userRepo.findByEmail(normalizedEmail);
      if (emailOwner) {
        throw new AuthError(
          'An account already exists for this email. Sign in to that account and link the provider from security settings.',
          'ACCOUNT_LINK_REQUIRED',
          409,
        );
      } else {
        isNewUser = true;
        const userId = crypto.randomUUID();
        const roleId = this.rbac ? await this.rbac.roleIdForNewUser(normalizedEmail, userId) : null;
        const createUserInput = {
          id: userId,
          email: normalizedEmail,
          passwordHash: null,
          firstName: profile.firstName,
          lastName: profile.lastName,
          avatarUrl: profile.avatarUrl,
          emailVerified: true,
          roleId,
        } satisfies Parameters<typeof this.userRepo.create>[0];
        const createAccountInput = {
          id: crypto.randomUUID(),
          userId,
          provider: params.provider,
          providerUserId: profile.providerUserId,
        };
        try {
          if (this.oauthAccountRepo.createUserAndAccount) {
            await this.oauthAccountRepo.createUserAndAccount(createUserInput, createAccountInput);
            user = await this.userRepo.findById(userId);
            if (!user) throw new AuthError('OAuth account creation failed.', 'INTERNAL_ERROR', 500);
          } else {
            user = await this.userRepo.create(createUserInput);
            await this.oauthAccountRepo.create(createAccountInput);
          }
        } catch (error) {
          if ((error as { code?: string }).code === 'P2002') {
            throw new AuthError('This identity is already associated with an account. Sign in and link it explicitly.', 'ACCOUNT_LINK_REQUIRED', 409);
          }
          throw error;
        }
      }
    }

    if (!user.isActive) {
      throw new AuthError('This account has been deactivated.', 'ACCOUNT_DEACTIVATED', 403);
    }

    await assertLegacySecondStepPossible(this.secondFactors, user);
    bestEffort(this.userRepo.update(user.id, { lastLoginAt: new Date() }));

    if (user.mfaEnabled) {
      if (!this.preAuthTokenStore) throw new AuthError('MFA challenge service unavailable.', 'SERVICE_UNAVAILABLE', 503);
      const preAuthToken = await this.preAuthTokenStore.create({
        userId: user.id,
        email: user.email,
        requestId: crypto.randomUUID(),
        primary: { method: 'federated', provider: params.provider },
      }, PRE_AUTH_TOKEN_TTL_SECONDS);
      return {
        sessionSecret: null,
        sessionHandle: null,
        isNewUser,
        linked: false,
        stepUp: false,
        mfaRequired: true,
        preAuthToken,
      };
    }

    const { secret, session } = await this.sessions.issue({
      user: { id: user.id, email: user.email, emailVerified: user.emailVerified },
      sessionClass: 'standard',
      authEvents: [{ method: 'federated', provider: params.provider }],
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      replaceSecret: params.currentSessionSecret ?? null,
    });

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: user.id,
      eventType: AuditEventType.OAUTH_LOGIN,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { provider: params.provider, isNewUser },
    });

    return {
      sessionSecret: secret,
      sessionHandle: session.handle,
      isNewUser,
      linked: false,
      stepUp: false,
    };
  }

  // -------------------------------------------------------------------------
  // Explicit link: the user is already authenticated and initiated this via
  // POST /oauth/:provider/link (step-up required at the route layer). No
  // session is created or rotated here — the user is already logged in.
  // -------------------------------------------------------------------------
  private async completeLink(
    linkUserId: string,
    params: { provider: OAuthProvider; userAgent: string; ipAddress: string },
    profile: Awaited<ReturnType<IOAuthProvider['getUserProfile']>>,
  ): Promise<OAuthCallbackResult> {
    const user = await this.userRepo.findById(linkUserId);
    if (!user) throw new NotFoundError('User');

    const existingLink = await this.oauthAccountRepo.findByProvider(params.provider, profile.providerUserId);

    if (existingLink && existingLink.userId !== linkUserId) {
      throw new ConflictError(
        'This provider account is already linked to a different account.',
        'OAUTH_ACCOUNT_ALREADY_LINKED_ELSEWHERE',
      );
    }

    if (existingLink) {
      // Already linked to this same account — idempotent no-op.
      return { sessionSecret: null, sessionHandle: null, isNewUser: false, linked: true, stepUp: false };
    }

    await this.oauthAccountRepo.create({
      id: crypto.randomUUID(),
      userId: linkUserId,
      provider: params.provider,
      providerUserId: profile.providerUserId,
    });

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: linkUserId,
      eventType: AuditEventType.OAUTH_LINK_ADDED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { provider: params.provider },
    });

    return { sessionSecret: null, sessionHandle: null, isNewUser: false, linked: true, stepUp: false };
  }

  // -------------------------------------------------------------------------
  // OAuth step-up: the user is already authenticated, reauthenticates with a
  // linked provider, and we mark the current session as freshly verified.
  // Identity is checked by (provider, provider_user_id), never by email.
  // -------------------------------------------------------------------------
  private async completeStepUp(
    stepUpUserId: string,
    sessionHandle: string,
    params: { provider: OAuthProvider; userAgent: string; ipAddress: string },
    profile: Awaited<ReturnType<IOAuthProvider['getUserProfile']>>,
  ): Promise<OAuthCallbackResult> {
    const user = await this.userRepo.findById(stepUpUserId);
    if (!user) throw new NotFoundError('User');
    if (!user.isActive) {
      throw new AuthError('This account has been deactivated.', 'ACCOUNT_DEACTIVATED', 403);
    }

    const existingLink = await this.oauthAccountRepo.findByProvider(params.provider, profile.providerUserId);
    if (!existingLink || existingLink.userId !== stepUpUserId) {
      throw new AuthError(
        'Provider verification did not match a connected account on this user.',
        'INVALID_CREDENTIALS',
        401,
      );
    }

    await this.sessions.stepUpByHandle(sessionHandle, [{ method: 'federated', provider: params.provider }]);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: stepUpUserId,
      eventType: AuditEventType.STEP_UP_COMPLETED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { method: 'oauth', provider: params.provider },
    });

    return { sessionSecret: null, sessionHandle: null, isNewUser: false, linked: false, stepUp: true };
  }
}
