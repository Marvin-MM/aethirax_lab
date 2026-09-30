/**
 * LEGACY direct password login (decision D12). Credential checking
 * (throttling layers, dummy-hash timing equalisation, generic errors, lazy
 * policy upgrade) lives in PasswordAuthenticator, shared with the hosted
 * sign-in. This use case then either issues an MFA pre-auth challenge or an
 * SSO session.
 */
import type {
  IUserRepository,
  IPasswordHasher,
  IAuditLogRepository,
  ILoginAttemptTracker,
  IRateLimiter,
  IPreAuthTokenStore,
} from '../../ports/outbound/index.js';
import { sha256Hex } from '../../shared/crypto/hash.js';
import { PasswordAuthenticator, type PasswordAuthenticationConfig } from '../../contexts/credential/application/password-authenticator.js';
import type { SessionService } from '../../contexts/session/application/session.service.js';
import type { SessionClass } from '../../contexts/session/domain/session-class.js';
import { AuditEventType } from '../../shared/types/index.js';
import type { UserProfile } from '../../shared/types/index.js';
import { toPublicUser } from '../mappers/public-user.mapper.js';
import type { RbacService } from '../services/rbac.service.js';
import { PRE_AUTH_TOKEN_TTL_SECONDS } from '../../shared/constants.js';
import type { ISecondFactorInventory } from '../../contexts/credential/ports/second-factor-inventory.port.js';
import { assertLegacySecondStepPossible } from '../../contexts/credential/application/legacy-second-factor-guard.js';
import type { IFeatureGate } from '../../contexts/platform/ports/feature-gate.port.js';

export interface LoginInput {
  email: string;
  password: string;
  rememberMe?: boolean;
  userAgent: string;
  ipAddress: string;
  /** Random per-attempt secret the route also sets as an HttpOnly cookie; binds the MFA challenge to this browser. */
  browserBinding?: string;
  /** Secret of the session this browser already had, if any: rotated out on success. */
  currentSessionSecret?: string | null;
}

export type LoginOutput =
  | { mfaRequired: false; user: UserProfile; sessionSecret: string; sessionHandle: string; sessionClass: SessionClass }
  | { mfaRequired: true; preAuthToken: string };

export class LoginUseCase {
  private readonly authenticator: PasswordAuthenticator;

  constructor(
    private readonly userRepo: IUserRepository,
    passwordHasher: IPasswordHasher,
    private readonly sessions: SessionService,
    private readonly auditRepo: IAuditLogRepository,
    loginTracker: ILoginAttemptTracker,
    rateLimiter: IRateLimiter,
    private readonly preAuthTokenStore: IPreAuthTokenStore,
    config: PasswordAuthenticationConfig,
    private readonly rbac: RbacService,
    private readonly secondFactors?: ISecondFactorInventory,
    private readonly features?: IFeatureGate,
  ) {
    this.authenticator = new PasswordAuthenticator(userRepo, passwordHasher, auditRepo, loginTracker, rateLimiter, config);
  }

  async execute(input: LoginInput): Promise<LoginOutput> {
    await this.features?.assertAvailable('password_login', 'Password sign-in is temporarily unavailable.');
    const user = await this.authenticator.authenticate(input);
    await assertLegacySecondStepPossible(this.secondFactors, user);

    // Priority 11: password alone is not enough for an MFA-enabled account.
    // Issue a pre-auth challenge instead of a real session — the pre-auth
    // token lives in a Redis namespace the session middleware never reads,
    // so it cannot reach authenticated routes no matter what.
    if (user.mfaEnabled) {
      void this.auditRepo.create({
        id: crypto.randomUUID(),
        userId: user.id,
        eventType: AuditEventType.LOGIN_SUCCESS,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
        metadata: { stage: 'password_verified_awaiting_mfa' },
      });

      const preAuthToken = await this.preAuthTokenStore.create(
        {
          userId: user.id,
          email: user.email,
          requestId: crypto.randomUUID(),
          ...(input.browserBinding && { bindingHash: sha256Hex(input.browserBinding, input.userAgent) }),
        },
        PRE_AUTH_TOKEN_TTL_SECONDS,
      );

      return { mfaRequired: true, preAuthToken };
    }

    // New SSO session; any session this browser already had is rotated out.
    const { secret, session } = await this.sessions.issue({
      user: { id: user.id, email: user.email, emailVerified: user.emailVerified },
      sessionClass: input.rememberMe ? 'remembered' : 'standard',
      authEvents: [{ method: 'password' }],
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      replaceSecret: input.currentSessionSecret ?? null,
    });

    // Audit success
    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: user.id,
      eventType: AuditEventType.LOGIN_SUCCESS,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });

    const { roleName, permissions } = await this.rbac.resolve(user.roleId);
    const userProfile: UserProfile = toPublicUser(user, [], roleName, permissions);

    return {
      mfaRequired: false,
      user: userProfile,
      sessionSecret: secret,
      sessionHandle: session.handle,
      sessionClass: session.sessionClass,
    };
  }
}
