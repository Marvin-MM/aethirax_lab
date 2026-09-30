/**
 * MFA use cases (Priority 11): TOTP setup/activation/disable, recovery
 * codes, and the pre-auth challenge that completes an MFA login.
 *
 * Step-up enforcement (fresh re-auth within the last 5 minutes) for
 * activate/disable/regenerate lives in the route layer via
 * step-up.middleware.ts's requireStepUp(), not in these use-cases — they
 * assume the caller has already been authorized to perform a sensitive
 * change.
 */
import type {
  IUserRepository,
  IAuditLogRepository,
  IMfaFactorRepository,
  IRecoveryCodeRepository,
  ITotpService,
  IOtpHasher,
  ICacheStore,
  IPreAuthTokenStore,
  IPasswordHasher,
} from '../../ports/outbound/index.js';
import { encryptWithKeyRing, decryptWithKeyRing } from '../../shared/crypto/encryption.js';
import type { KeyLike } from '../../shared/crypto/key-ring.js';
import { generateRecoveryCodes, normalizeRecoveryCode } from '../../shared/crypto/recovery-codes.js';
import { AuthError, NotFoundError, OtpError } from '../../shared/errors/index.js';
import { AuditEventType } from '../../shared/types/index.js';
import {
  MFA_PENDING_FACTOR_TTL_MINUTES,
  RECOVERY_CODE_COUNT,
  PRE_AUTH_TOKEN_TTL_SECONDS,
  PRE_AUTH_MAX_ATTEMPTS,
  STEP_UP_MAX_ATTEMPTS,
  STEP_UP_ATTEMPT_WINDOW_SECONDS,
} from '../../shared/constants.js';
import { assertPasswordUpgradeNotBlocking } from '../shared/password-upgrade.js';
import { bestEffort } from '../shared/best-effort.js';
import { Password } from '../../domain/value-objects/password.js';
import { sha256Hex, constantTimeEquals } from '../../shared/crypto/hash.js';
import type { SessionService } from '../../contexts/session/application/session.service.js';
import type { SessionClass } from '../../contexts/session/domain/session-class.js';
import type { AuthenticationEvent } from '../../contexts/credential/domain/assurance.js';
import { assertSecondFactorRemovalAllowed } from '../../contexts/credential/domain/password-policy.js';
import type { ISecondFactorInventory } from '../../contexts/credential/ports/second-factor-inventory.port.js';
import { assertLegacySecondStepPossible } from '../../contexts/credential/application/legacy-second-factor-guard.js';
import type { ISecurityNotifier } from '../../contexts/notification/ports/security-notifier.port.js';
import type { ISensitiveChangeGuard } from '../../contexts/identity/ports/sensitive-change-guard.port.js';

// ---------------------------------------------------------------------------
// Setup TOTP
// ---------------------------------------------------------------------------
export class SetupTotpUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly mfaFactorRepo: IMfaFactorRepository,
    private readonly totpService: ITotpService,
    private readonly auditRepo: IAuditLogRepository,
    private readonly encryptionKey: KeyLike,
    private readonly guard?: ISensitiveChangeGuard,
  ) {}

  async execute(params: { userId: string; ipAddress: string; userAgent: string }): Promise<{
    factorId: string;
    secret: string;
    otpauthUri: string;
  }> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    assertPasswordUpgradeNotBlocking(user);
    await this.guard?.assertAllowed(user.id, 'second_factor');

    // Only one pending factor at a time.
    await this.mfaFactorRepo.expireAllPendingForUser(params.userId);

    const secret = this.totpService.generateSecret();
    const secretEncrypted = await encryptWithKeyRing(secret, this.encryptionKey);
    const expiresAt = new Date(Date.now() + MFA_PENDING_FACTOR_TTL_MINUTES * 60 * 1000);

    const factor = await this.mfaFactorRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      type: 'totp',
      secretEncrypted,
      expiresAt,
    });

    const otpauthUri = this.totpService.buildOtpauthUri(secret, user.email);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.MFA_ENABLED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { stage: 'setup' },
    });

    return { factorId: factor.id, secret, otpauthUri };
  }
}

// ---------------------------------------------------------------------------
// Activate TOTP (step-up required — enforced by the route)
// ---------------------------------------------------------------------------
export class ActivateTotpUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly mfaFactorRepo: IMfaFactorRepository,
    private readonly recoveryCodeRepo: IRecoveryCodeRepository,
    private readonly totpService: ITotpService,
    private readonly recoveryCodeHasher: IOtpHasher,
    private readonly cacheStore: ICacheStore,
    private readonly auditRepo: IAuditLogRepository,
    private readonly encryptionKey: KeyLike,
    private readonly notifier?: ISecurityNotifier,
    private readonly guard?: ISensitiveChangeGuard,
  ) {}

  async execute(params: { userId: string; code: string; ipAddress: string; userAgent: string }): Promise<{
    recoveryCodes: string[];
  }> {
    const factor = await this.mfaFactorRepo.findPendingTotpByUserId(params.userId);
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    assertPasswordUpgradeNotBlocking(user);
    await this.guard?.assertAllowed(user.id, 'second_factor');
    if (!factor || !factor.secretEncrypted) {
      throw new OtpError('No pending TOTP setup found. Please start setup again.', 'OTP_INVALID');
    }

    const secret = await decryptWithKeyRing(factor.secretEncrypted, this.encryptionKey);
    const lastStepKey = `totp_last_step:${factor.id}`;
    const lastStepRaw = await this.cacheStore.get(lastStepKey);
    const afterTimeStep = lastStepRaw ? Number.parseInt(lastStepRaw, 10) : undefined;

    const result = await this.totpService.verify(secret, params.code, afterTimeStep);
    // Claiming the time step is what actually consumes the code. Reading the
    // last step and writing it back separately let two concurrent requests
    // presenting the same code both observe the older step and both succeed;
    // the claim is atomic, so exactly one of them wins.
    const claimed = result.valid && result.timeStep !== undefined
      ? await this.cacheStore.setIfGreater(lastStepKey, result.timeStep, MFA_PENDING_FACTOR_TTL_MINUTES * 60)
      : false;
    if (!result.valid || !claimed) {
      throw new OtpError('Invalid authentication code.', 'OTP_INVALID');
    }

    await this.mfaFactorRepo.activate(factor.id);
    await this.userRepo.update(params.userId, { mfaEnabled: true });

    const recoveryCodes = generateRecoveryCodes(RECOVERY_CODE_COUNT);
    await this.recoveryCodeRepo.deleteAllForUser(params.userId); // clear any stale set from a prior enrollment
    await this.recoveryCodeRepo.createMany(
      params.userId,
      await Promise.all(
        recoveryCodes.map(async (code) => ({
          id: crypto.randomUUID(),
          codeHash: await this.recoveryCodeHasher.hash(normalizeRecoveryCode(code)),
          codeKid: this.recoveryCodeHasher.currentKid?.() ?? 'v1',
        })),
      ),
    );

    const eventId = crypto.randomUUID();
    void this.auditRepo.create({
      id: eventId,
      userId: params.userId,
      eventType: AuditEventType.MFA_ACTIVATED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    await this.notifier?.notify({ type: 'totp_added', userId: params.userId, recipients: [user.email], occurredAt: new Date(), eventId: eventId, details: { ipAddress: params.ipAddress } });

    return { recoveryCodes };
  }
}

// ---------------------------------------------------------------------------
// Disable MFA (step-up required — enforced by the route)
// ---------------------------------------------------------------------------
export class DisableMfaUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly mfaFactorRepo: IMfaFactorRepository,
    private readonly recoveryCodeRepo: IRecoveryCodeRepository,
    private readonly auditRepo: IAuditLogRepository,
    private readonly secondFactors: ISecondFactorInventory,
    private readonly notifier?: ISecurityNotifier,
    private readonly guard?: ISensitiveChangeGuard,
  ) {}

  async execute(params: { userId: string; ipAddress: string; userAgent: string }): Promise<void> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    assertPasswordUpgradeNotBlocking(user);
    await this.guard?.assertAllowed(user.id, 'second_factor');

    // §6.1: removing every TOTP authenticator leaves only passkeys. If none
    // remain and the password is shorter than 15 characters, the user must
    // set a compliant password first.
    const counts = await this.secondFactors.count(params.userId);
    try {
      assertSecondFactorRemovalAllowed({
        hasPassword: user.passwordHash !== null,
        passwordRequiresSecondFactor: user.passwordRequiresSecondFactor,
        remainingSecondFactorsAfterRemoval: counts.passkeys,
      });
    } catch (err) {
      void this.auditRepo.create({
        id: crypto.randomUUID(),
        userId: params.userId,
        eventType: AuditEventType.SECOND_FACTOR_REMOVAL_BLOCKED,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
        severity: 'warning',
        metadata: { factor: 'totp' },
      });
      throw err;
    }

    await this.mfaFactorRepo.revokeAllForUser(params.userId);
    // Recovery codes back up the remaining passkeys, if any.
    if (counts.passkeys === 0) await this.recoveryCodeRepo.deleteAllForUser(params.userId);
    await this.userRepo.update(params.userId, { mfaEnabled: false });

    const eventId = crypto.randomUUID();
    void this.auditRepo.create({
      id: eventId,
      userId: params.userId,
      eventType: AuditEventType.MFA_DISABLED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    await this.notifier?.notify({ type: 'totp_removed', userId: params.userId, recipients: [user.email], occurredAt: new Date(), eventId: eventId, details: { ipAddress: params.ipAddress } });
  }
}

// ---------------------------------------------------------------------------
// Regenerate Recovery Codes (step-up required — enforced by the route)
// ---------------------------------------------------------------------------
export class RegenerateRecoveryCodesUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly recoveryCodeRepo: IRecoveryCodeRepository,
    private readonly recoveryCodeHasher: IOtpHasher,
    private readonly auditRepo: IAuditLogRepository,
    private readonly notifier?: ISecurityNotifier,
    private readonly guard?: ISensitiveChangeGuard,
  ) {}

  async execute(params: { userId: string; ipAddress: string; userAgent: string }): Promise<{ recoveryCodes: string[] }> {
    const user = await this.userRepo.findById(params.userId);
    if (!user) throw new NotFoundError('User');
    assertPasswordUpgradeNotBlocking(user);
    await this.guard?.assertAllowed(user.id, 'second_factor');

    const recoveryCodes = generateRecoveryCodes(RECOVERY_CODE_COUNT);
    await this.recoveryCodeRepo.deleteAllForUser(params.userId);
    await this.recoveryCodeRepo.createMany(
      params.userId,
      await Promise.all(
        recoveryCodes.map(async (code) => ({
          id: crypto.randomUUID(),
          codeHash: await this.recoveryCodeHasher.hash(normalizeRecoveryCode(code)),
          codeKid: this.recoveryCodeHasher.currentKid?.() ?? 'v1',
        })),
      ),
    );

    const eventId = crypto.randomUUID();
    void this.auditRepo.create({
      id: eventId,
      userId: params.userId,
      eventType: AuditEventType.RECOVERY_CODES_REGENERATED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    await this.notifier?.notify({ type: 'recovery_codes_regenerated', userId: params.userId, recipients: [user.email], occurredAt: new Date(), eventId: eventId, details: { ipAddress: params.ipAddress } });

    return { recoveryCodes };
  }
}

// ---------------------------------------------------------------------------
// Issue Pre-auth Challenge (called from LoginUseCase when mfaEnabled)
// ---------------------------------------------------------------------------
export class IssuePreAuthChallengeUseCase {
  constructor(private readonly preAuthTokenStore: IPreAuthTokenStore) {}

  async execute(params: { userId: string; email: string; requestId: string }): Promise<{ preAuthToken: string }> {
    const preAuthToken = await this.preAuthTokenStore.create(
      { userId: params.userId, email: params.email, requestId: params.requestId },
      PRE_AUTH_TOKEN_TTL_SECONDS,
    );
    return { preAuthToken };
  }
}

// ---------------------------------------------------------------------------
// Verify MFA Challenge (completes login — creates the real session)
// ---------------------------------------------------------------------------
export class VerifyMfaChallengeUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly mfaFactorRepo: IMfaFactorRepository,
    private readonly recoveryCodeRepo: IRecoveryCodeRepository,
    private readonly totpService: ITotpService,
    private readonly recoveryCodeHasher: IOtpHasher,
    private readonly preAuthTokenStore: IPreAuthTokenStore,
    private readonly cacheStore: ICacheStore,
    private readonly sessions: SessionService,
    private readonly auditRepo: IAuditLogRepository,
    private readonly encryptionKey: KeyLike,
  ) {}

  async execute(params: {
    preAuthToken: string;
    code: string;
    rememberMe?: boolean;
    ipAddress: string;
    userAgent: string;
    /** Value of the browser-binding cookie set by the password step, if any. */
    browserBinding?: string;
    /** Secret of the session this browser already had, if any: rotated out on success. */
    currentSessionSecret?: string | null;
  }): Promise<{ sessionSecret: string; sessionHandle: string; sessionClass: SessionClass; userId: string; email: string }> {
    const data = await this.preAuthTokenStore.get(params.preAuthToken);
    if (!data) {
      throw new OtpError('This login challenge has expired. Please log in again.', 'OTP_EXPIRED');
    }

    // A token bound to a browser is only usable from that browser. A
    // mismatch means the token left the browser it was issued to: destroy it.
    if (data.bindingHash) {
      const presented = params.browserBinding ? sha256Hex(params.browserBinding, params.userAgent) : '';
      if (!constantTimeEquals(presented, data.bindingHash)) {
        await this.preAuthTokenStore.destroy(params.preAuthToken);
        throw new OtpError('This login challenge has expired. Please log in again.', 'OTP_EXPIRED');
      }
    }

    const attempts = await this.preAuthTokenStore.incrementAttempts(params.preAuthToken);
    if (attempts > PRE_AUTH_MAX_ATTEMPTS) {
      await this.preAuthTokenStore.destroy(params.preAuthToken);
      throw new OtpError('Too many attempts. Please log in again.', 'OTP_MAX_ATTEMPTS');
    }

    const user = await this.userRepo.findById(data.userId);
    if (!user || !user.isActive) {
      await this.preAuthTokenStore.destroy(params.preAuthToken);
      throw new AuthError('Account unavailable.', 'INVALID_CREDENTIALS', 401);
    }

    const isRecoveryCode = normalizeRecoveryCode(params.code).length > 6;
    let verified = false;
    let usedRecoveryCode = false;

    if (isRecoveryCode) {
      verified = await this.recoveryCodeRepo.consume(user.id, (hash, kid) =>
        this.recoveryCodeHasher.verify(hash, normalizeRecoveryCode(params.code), kid),
      );
      usedRecoveryCode = verified;
    } else {
      const factor = await this.mfaFactorRepo.findActiveTotpByUserId(user.id);
      if (factor?.secretEncrypted) {
        const secret = await decryptWithKeyRing(factor.secretEncrypted, this.encryptionKey);
        const lastStepKey = `totp_last_step:${factor.id}`;
        const lastStepRaw = await this.cacheStore.get(lastStepKey);
        const afterTimeStep = lastStepRaw ? Number.parseInt(lastStepRaw, 10) : undefined;

        const result = await this.totpService.verify(secret, params.code, afterTimeStep);
        // The atomic claim is the consumption of the code — see the comment on
        // activation above. A request that loses the claim is a replay.
        verified = result.valid
          && result.timeStep !== undefined
          && await this.cacheStore.setIfGreater(lastStepKey, result.timeStep, 120);
        if (verified) {
          await this.mfaFactorRepo.touchLastUsedAt(factor.id);
        }
      }
    }

    if (!verified) {
      throw new OtpError('Invalid authentication code.', 'OTP_INVALID');
    }

    // Single-use — destroy now that the outcome is final.
    await this.preAuthTokenStore.destroy(params.preAuthToken);

    const primary: AuthenticationEvent = data.primary?.method === 'federated'
      ? { method: 'federated', provider: data.primary.provider }
      : { method: 'password' };
    const { secret, session } = await this.sessions.issue({
      user: { id: user.id, email: user.email, emailVerified: user.emailVerified },
      sessionClass: (params.rememberMe ?? data.rememberMe) ? 'remembered' : 'standard',
      authEvents: [primary, usedRecoveryCode ? { method: 'recovery_code' } : { method: 'totp' }],
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      replaceSecret: params.currentSessionSecret ?? null,
    });
    bestEffort(this.userRepo.update(user.id, { lastLoginAt: new Date() }));

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: user.id,
      eventType: AuditEventType.MFA_VERIFIED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    if (usedRecoveryCode) {
      void this.auditRepo.create({
        id: crypto.randomUUID(),
        userId: user.id,
        eventType: AuditEventType.RECOVERY_CODE_USED,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
      });
    }

    return {
      sessionSecret: secret,
      sessionHandle: session.handle,
      sessionClass: session.sessionClass,
      userId: user.id,
      email: user.email,
    };
  }
}

// ---------------------------------------------------------------------------
// Step-up (fresh re-auth) — POST /auth/step-up
// ---------------------------------------------------------------------------
export class StepUpUseCase {
  constructor(
    private readonly userRepo: IUserRepository,
    private readonly passwordHasher: IPasswordHasher,
    private readonly mfaFactorRepo: IMfaFactorRepository,
    private readonly recoveryCodeRepo: IRecoveryCodeRepository,
    private readonly totpService: ITotpService,
    private readonly recoveryCodeHasher: IOtpHasher,
    private readonly cacheStore: ICacheStore,
    private readonly sessions: SessionService,
    private readonly auditRepo: IAuditLogRepository,
    private readonly encryptionKey: KeyLike,
    private readonly secondFactors?: ISecondFactorInventory,
  ) {}

  async execute(params: {
    userId: string;
    /** Public handle of the session being stepped up. */
    sessionHandle: string;
    password: string;
    mfaCode?: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const user = await this.userRepo.findById(params.userId);
    if (!user || !user.passwordHash) {
      throw new AuthError('Step-up verification failed.', 'INVALID_CREDENTIALS', 401);
    }
    await assertLegacySecondStepPossible(this.secondFactors, user);

    // Attempt cap on password verification: /auth/step-up only requires a
    // valid session, so without this a stolen session cookie would be an
    // unthrottled online oracle for the account password. Counted before
    // the verify (a failure can't dodge the increment), cleared only after
    // the whole step-up (password + MFA, if enabled) succeeds.
    const passwordAttemptsKey = `stepup_pw_attempts:${user.id}`;
    const passwordAttempts = await this.cacheStore.incr(passwordAttemptsKey, STEP_UP_ATTEMPT_WINDOW_SECONDS);
    if (passwordAttempts > STEP_UP_MAX_ATTEMPTS) {
      throw new AuthError('Too many step-up attempts. Please try again later.', 'INVALID_CREDENTIALS', 401);
    }

    const validPassword = await this.passwordHasher.verify(user.passwordHash, Password.fromRaw(params.password).rawValue);
    if (!validPassword) {
      throw new AuthError('Password is incorrect.', 'INVALID_CREDENTIALS', 401);
    }

    let usedRecoveryCode = false;

    if (user.mfaEnabled) {
      if (!params.mfaCode) {
        throw new AuthError('An authentication code is required to step up.', 'INVALID_CREDENTIALS', 401);
      }

      const isRecoveryCode = normalizeRecoveryCode(params.mfaCode).length > 6;
      let verified = false;

      if (isRecoveryCode) {
        const attempts = await this.cacheStore.incr(`stepup_recovery_attempts:${user.id}`, PRE_AUTH_TOKEN_TTL_SECONDS);
        if (attempts > PRE_AUTH_MAX_ATTEMPTS) {
          throw new AuthError('Too many authentication-code attempts.', 'INVALID_CREDENTIALS', 401);
        }
        verified = await this.recoveryCodeRepo.consume(user.id, (hash, kid) =>
          this.recoveryCodeHasher.verify(hash, normalizeRecoveryCode(params.mfaCode!), kid),
        );
        usedRecoveryCode = verified;
      } else {
        const attempts = await this.cacheStore.incr(`stepup_totp_attempts:${user.id}`, PRE_AUTH_TOKEN_TTL_SECONDS);
        if (attempts > PRE_AUTH_MAX_ATTEMPTS) {
          throw new AuthError('Too many authentication-code attempts.', 'INVALID_CREDENTIALS', 401);
        }
        const factor = await this.mfaFactorRepo.findActiveTotpByUserId(user.id);
        if (factor?.secretEncrypted) {
          const secret = await decryptWithKeyRing(factor.secretEncrypted, this.encryptionKey);
          const lastStepKey = `totp_last_step:${factor.id}`;
          const lastStepRaw = await this.cacheStore.get(lastStepKey);
          const afterTimeStep = lastStepRaw ? Number.parseInt(lastStepRaw, 10) : undefined;
          const result = await this.totpService.verify(secret, params.mfaCode, afterTimeStep);
          verified = result.valid
            && result.timeStep !== undefined
            && await this.cacheStore.setIfGreater(lastStepKey, result.timeStep, 120);
        }
      }

      if (!verified) {
        throw new AuthError('Invalid authentication code.', 'INVALID_CREDENTIALS', 401);
      }
    }

    await this.cacheStore.del(`stepup_pw_attempts:${user.id}`);
    await this.sessions.stepUpByHandle(params.sessionHandle, [
      { method: 'password' },
      ...(params.mfaCode ? [usedRecoveryCode ? { method: 'recovery_code' as const } : { method: 'totp' as const }] : []),
    ]);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.userId,
      eventType: AuditEventType.STEP_UP_COMPLETED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
    });
    if (usedRecoveryCode) {
      void this.auditRepo.create({
        id: crypto.randomUUID(),
        userId: params.userId,
        eventType: AuditEventType.RECOVERY_CODE_USED,
        ipAddress: params.ipAddress,
        userAgent: params.userAgent,
        metadata: { context: 'step_up' },
      });
    }
  }
}
