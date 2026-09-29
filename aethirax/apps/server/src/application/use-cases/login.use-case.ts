/**
 * Login use case (Priority 8: layered rate limiting, progressive backoff,
 * enumeration-safe responses).
 * - Validates credentials with timing-safe comparison
 * - Checks three independent throttling layers — per-IP, per-account
 *   (progressive backoff, never a permanent lock), and per-(IP, account) —
 *   and applies whichever is strictest
 * - Returns the SAME generic "invalid credentials" response whether the
 *   account doesn't exist, the password is wrong, or any throttling layer
 *   is in effect. Never reveals which. Timing is equalized by always
 *   running exactly one Argon2 verify (real hash or a fixed dummy hash) —
 *   no artificial sleep.
 * - Creates session and sets cookie on success
 * - Emits audit events for success and failure (server-side only — the
 *   distinction between throttled/invalid/inactive never reaches the client)
 */
import type {
  IUserRepository,
  IPasswordHasher,
  ISessionStore,
  IAuditLogRepository,
  ILoginAttemptTracker,
  IRateLimiter,
  IPreAuthTokenStore,
} from '../../ports/outbound/index.js';
import { Email } from '../../domain/value-objects/email.js';
import { sha256Hex } from '../../shared/crypto/hash.js';
import { checkPasswordStrength, Password } from '../../domain/value-objects/password.js';
import { Session } from '../../domain/entities/session.js';
import { InvalidCredentialsError } from '../../shared/errors/index.js';
import { AuditEventType } from '../../shared/types/index.js';
import type { UserProfile } from '../../shared/types/index.js';
import { toPublicUser } from '../mappers/public-user.mapper.js';
import type { RbacService } from '../services/rbac.service.js';
import { resolveSessionVersion } from '../shared/session-version.js';
import { passwordUpgradeGraceExpiresAt } from '../shared/password-upgrade.js';
import { bestEffort } from '../shared/best-effort.js';
import { PRE_AUTH_TOKEN_TTL_SECONDS } from '../../shared/constants.js';

// Real Argon2id hash of an unguessable, never-issued value — used to keep
// Argon2's own (dominant) cost the same whether the account exists or not.
const DUMMY_HASH =
  '$argon2id$v=19$m=65536,t=3,p=4$dGVzdHNhbHQ$7DX0Z0TW2BkPFzW5MFDQ6dF6CXDKM7JPGI6JXOClfz8';

export interface LoginInput {
  email: string;
  password: string;
  rememberMe?: boolean;
  userAgent: string;
  ipAddress: string;
  /** Random per-attempt secret the route also sets as an HttpOnly cookie; binds the MFA challenge to this browser. */
  browserBinding?: string;
}

export type LoginOutput =
  | { mfaRequired: false; user: UserProfile; sessionId: string; sessionExpiresAt: Date }
  | { mfaRequired: true; preAuthToken: string };

export class LoginUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly passwordHasher: IPasswordHasher,
    private readonly sessionStore: ISessionStore,
    private readonly auditRepo: IAuditLogRepository,
    private readonly loginTracker: ILoginAttemptTracker,
    private readonly rateLimiter: IRateLimiter,
    private readonly preAuthTokenStore: IPreAuthTokenStore,
    private readonly config: {
      loginRateMax: number;
      loginRateWindowMs: number;
      ipAccountRateMax: number;
      ipAccountRateWindowMs: number;
      sessionTtlDays: number;
      rememberMeTtlDays: number;
    },
    private readonly rbac: RbacService,
  ) {}

  async execute(input: LoginInput): Promise<LoginOutput> {
    const email = Email.create(input.email);

    // Layer 1: per-IP. Layer 2: per-account (progressive backoff — escalates,
    // never permanently locks the legitimate owner). Layer 3: per-(IP,
    // account) pair — slows credential stuffing against one target from one
    // source even before either single-dimension layer trips.
    const [ipRate, accountLocked, ipAccountRate] = await Promise.all([
      this.rateLimiter.check(`login:ip:${input.ipAddress}`, this.config.loginRateMax, this.config.loginRateWindowMs),
      this.loginTracker.isLocked(email.value),
      this.rateLimiter.check(
        `login:ipacct:${input.ipAddress}:${email.value}`,
        this.config.ipAccountRateMax,
        this.config.ipAccountRateWindowMs,
      ),
    ]);
    const throttled = !ipRate.allowed || accountLocked || !ipAccountRate.allowed;

    const user = await this.userRepo.findByEmail(email.value);

    // Always run exactly one Argon2 verify, real hash or dummy — this is
    // what equalizes response timing, not an artificial sleep.
    const isValid = await this.passwordHasher.verify(user?.passwordHash ?? DUMMY_HASH, Password.fromRaw(input.password).rawValue);

    if (throttled || !user || !isValid || !user.isActive) {
      if (user) {
        await this.loginTracker.increment(email.value);

        void this.auditRepo.create({
          id: crypto.randomUUID(),
          userId: user.id,
          eventType: AuditEventType.LOGIN_FAILURE,
          ipAddress: input.ipAddress,
          userAgent: input.userAgent,
          // Server-side only — the client response never distinguishes these.
          metadata: {
            reason: throttled ? 'throttled' : !user.isActive ? 'inactive' : 'invalid_credentials',
          },
        });
      }

      // Identical response regardless of which condition tripped — never
      // reveals account existence or throttling state to the caller.
      throw new InvalidCredentialsError();
    }

    // Success — reset failed attempts
    await this.loginTracker.reset(email.value);

    // Update last login timestamp (fire and forget)
    bestEffort(this.userRepo.update(user.id, { lastLoginAt: new Date() }));

    // Priority 6: lazy password-policy upgrade. Never blocks login — just
    // flags the account so the client can prompt a change at a convenient
    // time.
    const { valid: meetsCurrentPolicy } = checkPasswordStrength(input.password.normalize('NFKC'), user.mfaEnabled);
    if (!meetsCurrentPolicy && !user.passwordUpgradeRequired) {
      const now = new Date();
      bestEffort(this.userRepo.update(user.id, {
        passwordUpgradeRequired: true,
        passwordUpgradeRequiredAt: now,
        passwordUpgradeGraceExpiresAt: passwordUpgradeGraceExpiresAt(now),
      }));
    } else if (meetsCurrentPolicy && user.passwordUpgradeRequired) {
      bestEffort(this.userRepo.update(user.id, {
        passwordUpgradeRequired: false,
        passwordUpgradeRequiredAt: null,
        passwordUpgradeGraceExpiresAt: null,
      }));
    }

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

    // Create session. Session ID rotation (Priority 5) is a non-issue
    // here — login always mints a brand-new session, there is no prior
    // ID to retire.
    const ttlDays = input.rememberMe ? this.config.rememberMeTtlDays : this.config.sessionTtlDays;
    const ttlSeconds = ttlDays * 24 * 60 * 60;
    const sessionVersion = await resolveSessionVersion(this.sessionStore, user.id, user.sessionVersion);
    const session = Session.create({
      userId: user.id,
      email: user.email,
      emailVerified: user.emailVerified,
      userAgent: input.userAgent,
      ipAddress: input.ipAddress,
      ttlSeconds,
      sessionVersion,
      lastStepUpAt: new Date(),
    });

    await this.sessionStore.create(session, ttlSeconds);
    await this.sessionStore.addToUserSessionSet(user.id, session.sessionId, ttlSeconds);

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
      sessionId: session.sessionId,
      sessionExpiresAt: session.expiresAt,
    };
  }
}
