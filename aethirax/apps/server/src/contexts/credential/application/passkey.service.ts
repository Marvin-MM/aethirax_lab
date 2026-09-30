/**
 * Passkey ceremonies and management (§9) with `@simplewebauthn/server`.
 *
 * - RP ID = the exact Aethirax host; expected origin = the Aethirax public
 *   origin only.
 * - Challenges: random, Redis, 5 minutes, single use (GETDEL), bound to the
 *   interaction or session (`binding`) and to the user where known.
 * - Registration: discoverable (`residentKey: required`), UV preferred,
 *   attestation `none`, existing credentials excluded. Callers enforce the
 *   step-up (account settings) or the fresh-signup context.
 * - Login: usernameless, empty `allowCredentials` (never reveals whether an
 *   account exists; supports conditional UI). Every failure is the same
 *   generic error.
 * - Step-up: UV required.
 * - Sign counter: never a hard failure; a counter that was increasing and
 *   goes backwards is recorded as an anomaly.
 */
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { evaluateSignCount, normalizeDeviceName, toPasskeySummary, type PasskeySummary } from '../domain/passkey.js';
import type { IPasskeyRepository, IWebAuthnChallengeStore, WebAuthnCeremony } from '../ports/passkey.ports.js';
import type { ISecondFactorInventory } from '../ports/second-factor-inventory.port.js';
import { assertSecondFactorRemovalAllowed } from '../domain/password-policy.js';
import type { ISensitiveChangeGuard } from '../../identity/ports/sensitive-change-guard.port.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import type { IAuditLogRepository, IUserRepository } from '../../../ports/outbound/index.js';
import { AuthError, NotFoundError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import type { IFeatureGate } from '../../platform/ports/feature-gate.port.js';

export const WEBAUTHN_CHALLENGE_TTL_SECONDS = 300;
const TIMEOUT_MS = WEBAUTHN_CHALLENGE_TTL_SECONDS * 1000;

export class PasskeyVerificationError extends AuthError {
  constructor() {
    // One message for every failure: unknown credential, wrong origin/RP,
    // bad signature, reused challenge — never which.
    super('Passkey verification failed. Try again or use another sign-in method.', 'PASSKEY_VERIFICATION_FAILED', 401);
  }
}

export interface PasskeyConfig {
  rpId: string;
  rpName: string;
  origin: string;
}

export interface RequestMeta {
  ipAddress: string;
  userAgent: string;
}

export interface VerifiedPasskey {
  userId: string;
  userVerified: boolean;
  passkeyId: string;
}

export class PasskeyService {
  constructor(
    private readonly deps: {
      passkeys: IPasskeyRepository;
      challenges: IWebAuthnChallengeStore;
      users: IUserRepository;
      inventory: ISecondFactorInventory;
      notifier: ISecurityNotifier;
      audit: IAuditLogRepository;
      config: PasskeyConfig;
      /** Blocks factor changes during a pending recovery (§10.1). */
      guard?: ISensitiveChangeGuard;
      /** Kill switch `passkey_registration` (§14.5). */
      features?: IFeatureGate;
    },
  ) {}

  // ---------------------------------------------------------------------------
  // Registration
  // ---------------------------------------------------------------------------
  async registrationOptions(user: { id: string; email: string; displayName: string }, binding: string): Promise<PublicKeyCredentialCreationOptionsJSON> {
    await this.deps.features?.assertAvailable('passkey_registration', 'Adding passkeys is temporarily unavailable.');
    await this.deps.guard?.assertAllowed(user.id, 'second_factor');
    const existing = await this.deps.passkeys.listActive(user.id);
    const options = await generateRegistrationOptions({
      rpName: this.deps.config.rpName,
      rpID: this.deps.config.rpId,
      userName: user.email,
      userDisplayName: user.displayName || user.email,
      userID: new TextEncoder().encode(user.id),
      attestationType: 'none',
      timeout: TIMEOUT_MS,
      excludeCredentials: existing.map((p) => ({ id: p.credentialId, transports: p.transports as AuthenticatorTransportFuture[] })),
      authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'preferred' },
      supportedAlgorithmIDs: [-7, -257],
    });
    await this.deps.challenges.put('register', binding, { challenge: options.challenge, userId: user.id }, WEBAUTHN_CHALLENGE_TTL_SECONDS);
    return options;
  }

  async verifyRegistration(
    user: { id: string; email: string },
    binding: string,
    response: RegistrationResponseJSON,
    deviceName: string | null,
    meta: RequestMeta,
  ): Promise<PasskeySummary> {
    await this.deps.guard?.assertAllowed(user.id, 'second_factor');
    await this.deps.features?.assertAvailable('passkey_registration', 'Adding passkeys is temporarily unavailable.');
    const stored = await this.deps.challenges.take('register', binding);
    if (!stored || stored.userId !== user.id) throw new PasskeyVerificationError();

    let info;
    try {
      const result = await verifyRegistrationResponse({
        response,
        expectedChallenge: stored.challenge,
        expectedOrigin: this.deps.config.origin,
        expectedRPID: this.deps.config.rpId,
        requireUserVerification: false,
      });
      if (!result.verified || !result.registrationInfo) throw new Error('not verified');
      info = result.registrationInfo;
    } catch {
      throw new PasskeyVerificationError();
    }
    if (await this.deps.passkeys.findActiveByCredentialId(info.credential.id)) throw new PasskeyVerificationError();

    const count = (await this.deps.passkeys.listActive(user.id)).length;
    const passkey = await this.deps.passkeys.create({
      userId: user.id,
      credentialId: info.credential.id,
      publicKey: info.credential.publicKey,
      signCount: info.credential.counter,
      transports: info.credential.transports ?? response.response.transports ?? [],
      aaguid: info.aaguid && info.aaguid !== '00000000-0000-0000-0000-000000000000' ? info.aaguid : null,
      backupEligible: info.credentialDeviceType === 'multiDevice',
      backupState: info.credentialBackedUp,
      deviceName: normalizeDeviceName(deviceName, `Passkey ${count + 1}`),
    });

    const eventId = crypto.randomUUID();
    void this.deps.audit.create({
      id: eventId,
      userId: user.id,
      eventType: AuditEventType.PASSKEY_ADDED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      metadata: { passkeyId: passkey.id, synced: passkey.backupEligible && passkey.backupState, userVerified: info.userVerified },
    });
    await this.deps.notifier.notify({ type: 'passkey_added', userId: user.id, recipients: [user.email], occurredAt: new Date(), eventId, details: { ipAddress: meta.ipAddress, device: passkey.deviceName } });
    return toPasskeySummary(passkey);
  }

  // ---------------------------------------------------------------------------
  // Authentication (login / MFA / step-up)
  // ---------------------------------------------------------------------------
  /**
   * `login`: usernameless (no user, empty allowCredentials, UV preferred).
   * `mfa`: the user is known from the first factor (UV preferred).
   * `step_up`: re-verification of the signed-in user (UV required).
   */
  async authenticationOptions(ceremony: Exclude<WebAuthnCeremony, 'register'>, binding: string, userId: string | null): Promise<PublicKeyCredentialRequestOptionsJSON> {
    const allow = ceremony === 'login' || !userId ? [] : (await this.deps.passkeys.listActive(userId)).map((p) => ({
      id: p.credentialId,
      transports: p.transports as AuthenticatorTransportFuture[],
    }));
    const options = await generateAuthenticationOptions({
      rpID: this.deps.config.rpId,
      allowCredentials: allow,
      userVerification: ceremony === 'step_up' ? 'required' : 'preferred',
      timeout: TIMEOUT_MS,
    });
    await this.deps.challenges.put(ceremony, binding, { challenge: options.challenge, userId: ceremony === 'login' ? null : userId }, WEBAUTHN_CHALLENGE_TTL_SECONDS);
    return options;
  }

  async verifyAuthentication(
    ceremony: Exclude<WebAuthnCeremony, 'register'>,
    binding: string,
    response: AuthenticationResponseJSON,
    meta: RequestMeta,
    now: Date = new Date(),
  ): Promise<VerifiedPasskey> {
    const stored = await this.deps.challenges.take(ceremony, binding);
    if (!stored) throw new PasskeyVerificationError();
    const passkey = typeof response?.id === 'string' ? await this.deps.passkeys.findActiveByCredentialId(response.id) : null;
    if (!passkey || (stored.userId !== null && stored.userId !== passkey.userId)) {
      this.auditFailure(stored.userId, meta, 'unknown_credential');
      throw new PasskeyVerificationError();
    }

    let result;
    try {
      result = await verifyAuthenticationResponse({
        response,
        expectedChallenge: stored.challenge,
        expectedOrigin: this.deps.config.origin,
        expectedRPID: this.deps.config.rpId,
        requireUserVerification: ceremony === 'step_up',
        // Our own counter policy applies (synced passkeys stay at 0).
        credential: { id: passkey.credentialId, publicKey: passkey.publicKey as Uint8Array<ArrayBuffer>, counter: 0, transports: passkey.transports as AuthenticatorTransportFuture[] },
      });
    } catch {
      this.auditFailure(passkey.userId, meta, 'verification_failed');
      throw new PasskeyVerificationError();
    }
    if (!result.verified) {
      this.auditFailure(passkey.userId, meta, 'verification_failed');
      throw new PasskeyVerificationError();
    }

    const { newCounter, userVerified, credentialBackedUp } = result.authenticationInfo;
    const decision = evaluateSignCount(passkey.signCount, newCounter);
    if (decision.kind === 'anomaly') {
      void this.deps.audit.create({
        id: crypto.randomUUID(),
        userId: passkey.userId,
        eventType: AuditEventType.PASSKEY_COUNTER_ANOMALY,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        severity: 'warning',
        metadata: { passkeyId: passkey.id, storedCounter: passkey.signCount, presentedCounter: newCounter },
      });
    }
    await this.deps.passkeys.recordUse(passkey.id, decision.kind === 'advance' ? decision.next : null, credentialBackedUp, now);
    return { userId: passkey.userId, userVerified, passkeyId: passkey.id };
  }

  // ---------------------------------------------------------------------------
  // Management (account settings)
  // ---------------------------------------------------------------------------
  async list(userId: string): Promise<PasskeySummary[]> {
    return (await this.deps.passkeys.listActive(userId)).map(toPasskeySummary);
  }

  async rename(userId: string, id: string, name: string, meta: RequestMeta): Promise<void> {
    const deviceName = normalizeDeviceName(name, '');
    if (!deviceName) throw new AuthError('Enter a name for this passkey.', 'VALIDATION_ERROR', 400);
    if (!(await this.deps.passkeys.rename(userId, id, deviceName))) throw new NotFoundError('Passkey');
    void this.deps.audit.create({ id: crypto.randomUUID(), userId, eventType: AuditEventType.PASSKEY_RENAMED, ipAddress: meta.ipAddress, userAgent: meta.userAgent, metadata: { passkeyId: id } });
  }

  /** Callers enforce a fresh step-up. Follows the last-factor rule (§6.1). */
  async revoke(userId: string, id: string, meta: RequestMeta): Promise<void> {
    const user = await this.deps.users.findById(userId);
    if (!user) throw new NotFoundError('User');
    await this.deps.guard?.assertAllowed(userId, 'second_factor');
    const passkey = await this.deps.passkeys.findActiveById(userId, id);
    if (!passkey) throw new NotFoundError('Passkey');
    const counts = await this.deps.inventory.count(userId);
    try {
      assertSecondFactorRemovalAllowed({
        hasPassword: user.passwordHash !== null,
        passwordRequiresSecondFactor: user.passwordRequiresSecondFactor,
        remainingSecondFactorsAfterRemoval: counts.totp + counts.passkeys - 1,
      });
    } catch (err) {
      void this.deps.audit.create({
        id: crypto.randomUUID(), userId, eventType: AuditEventType.SECOND_FACTOR_REMOVAL_BLOCKED,
        ipAddress: meta.ipAddress, userAgent: meta.userAgent, severity: 'warning', metadata: { factor: 'passkey', passkeyId: id },
      });
      throw err;
    }
    if (!(await this.deps.passkeys.revoke(userId, id, new Date()))) throw new NotFoundError('Passkey');
    const eventId = crypto.randomUUID();
    void this.deps.audit.create({ id: eventId, userId, eventType: AuditEventType.PASSKEY_REMOVED, ipAddress: meta.ipAddress, userAgent: meta.userAgent, metadata: { passkeyId: id } });
    await this.deps.notifier.notify({ type: 'passkey_removed', userId, recipients: [user.email], occurredAt: new Date(), eventId, details: { ipAddress: meta.ipAddress, device: passkey.deviceName } });
  }

  /** Removes every passkey (Path B completion). */
  revokeAll(userId: string): Promise<number> {
    return this.deps.passkeys.revokeAll(userId, new Date());
  }

  private auditFailure(userId: string | null, meta: RequestMeta, reason: string): void {
    void this.deps.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.PASSKEY_AUTHENTICATION_FAILED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'warning',
      metadata: { reason },
    });
  }
}
