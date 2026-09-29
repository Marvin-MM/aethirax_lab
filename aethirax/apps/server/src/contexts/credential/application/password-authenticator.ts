/**
 * Primary password authentication, shared by the hosted sign-in
 * (Interaction API) and the legacy direct-login API.
 *
 * - Three independent throttling layers — per-IP, per-account (progressive
 *   backoff, never a permanent lock) and per-(IP, account) — whichever is
 *   strictest applies.
 * - Exactly one Argon2 verification per attempt, against the real hash or a
 *   dummy hash produced with the SAME configured parameters, so timing does
 *   not reveal whether the account exists.
 * - One generic error for every failure (unknown account, wrong password,
 *   throttled, inactive). The distinction is audited server-side only.
 * - Lazy policy upgrade: a stored password that no longer meets the policy
 *   is flagged (`password_upgrade_required`), never blocking sign-in.
 */
import { randomBytes } from 'node:crypto';
import type {
  IAuditLogRepository,
  ILoginAttemptTracker,
  IPasswordHasher,
  IRateLimiter,
  IUserRepository,
} from '../../../ports/outbound/index.js';
import type { User } from '../../../domain/entities/index.js';
import { Email } from '../../../domain/value-objects/email.js';
import { checkPasswordStrength, Password } from '../../../domain/value-objects/password.js';
import { InvalidCredentialsError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import { passwordUpgradeGraceExpiresAt } from '../../../application/shared/password-upgrade.js';
import { bestEffort } from '../../../application/shared/best-effort.js';

export interface PasswordAuthenticationConfig {
  loginRateMax: number;
  loginRateWindowMs: number;
  ipAccountRateMax: number;
  ipAccountRateWindowMs: number;
}

export class PasswordAuthenticator {
  private dummyHash: Promise<string> | null = null;

  constructor(
    private readonly users: IUserRepository,
    private readonly hasher: IPasswordHasher,
    private readonly audit: IAuditLogRepository,
    private readonly loginTracker: ILoginAttemptTracker,
    private readonly rateLimiter: IRateLimiter,
    private readonly config: PasswordAuthenticationConfig,
  ) {}

  /** Returns the authenticated user or throws the generic InvalidCredentialsError. */
  async authenticate(input: { email: string; password: string; ipAddress: string; userAgent: string }): Promise<User> {
    const email = Email.create(input.email);
    const [ipRate, accountLocked, ipAccountRate] = await Promise.all([
      this.rateLimiter.check(`login:ip:${input.ipAddress}`, this.config.loginRateMax, this.config.loginRateWindowMs),
      this.loginTracker.isLocked(email.value),
      this.rateLimiter.check(`login:ipacct:${input.ipAddress}:${email.value}`, this.config.ipAccountRateMax, this.config.ipAccountRateWindowMs),
    ]);
    const throttled = !ipRate.allowed || accountLocked || !ipAccountRate.allowed;

    const user = await this.users.findByEmail(email.value);
    const candidate = Password.fromRaw(input.password).rawValue;
    const isValid = await this.hasher.verify(user?.passwordHash ?? (await this.getDummyHash()), candidate);

    if (throttled || !user || !isValid || !user.isActive) {
      if (user) {
        await this.loginTracker.increment(email.value);
        void this.audit.create({
          id: crypto.randomUUID(),
          userId: user.id,
          eventType: AuditEventType.LOGIN_FAILURE,
          ipAddress: input.ipAddress,
          userAgent: input.userAgent,
          metadata: { reason: throttled ? 'throttled' : !user.isActive ? 'inactive' : 'invalid_credentials' },
        });
      }
      throw new InvalidCredentialsError();
    }

    await this.loginTracker.reset(email.value);
    bestEffort(this.users.update(user.id, { lastLoginAt: new Date() }));

    const { valid: meetsPolicy } = checkPasswordStrength(candidate, user.mfaEnabled);
    if (!meetsPolicy && !user.passwordUpgradeRequired) {
      const now = new Date();
      bestEffort(this.users.update(user.id, {
        passwordUpgradeRequired: true,
        passwordUpgradeRequiredAt: now,
        passwordUpgradeGraceExpiresAt: passwordUpgradeGraceExpiresAt(now),
      }));
    } else if (meetsPolicy && user.passwordUpgradeRequired) {
      bestEffort(this.users.update(user.id, { passwordUpgradeRequired: false, passwordUpgradeRequiredAt: null, passwordUpgradeGraceExpiresAt: null }));
    }
    return user;
  }

  /** A hash of a random, never-issued value made with the configured parameters. */
  private getDummyHash(): Promise<string> {
    this.dummyHash ??= this.hasher.hash(randomBytes(32).toString('base64url'));
    return this.dummyHash;
  }
}
