/**
 * The single implementation of "what an SSO session is" (§7): issuing,
 * validating, stepping up, revoking and listing sessions. Used by the
 * hosted-UI flows (Interaction API), the legacy direct-auth HTTP API, the
 * OIDC provider and the legacy gRPC validation methods alike.
 *
 * Fails closed: the store is wrapped by the Redis circuit breaker, so an
 * unreachable Redis surfaces as AuthSessionStoreUnavailableError (503) —
 * there is no fallback authentication path.
 */
import { createHash, randomBytes } from 'node:crypto';
import type { ISsoSessionStore, LegacySessionRecord } from '../ports/sso-session-store.port.js';
import { SsoSession, type SsoSessionState } from '../domain/sso-session.js';
import type { SessionClass, SessionClassPolicy } from '../domain/session-class.js';
import type { CoarseLocation, DeviceInfo } from '../domain/device.js';
import { AuthenticationContext } from '../../credential/domain/authentication-context.js';
import type { AuthenticationEvent } from '../../credential/domain/assurance.js';

export type SessionRevocationReason =
  | 'logout'
  | 'logout_all'
  | 'user_revoked'
  | 'admin_revoked'
  | 'service_revoked'
  | 'credential_change'
  | 'security_lockdown'
  | 'account_state_change'
  | 'rotation'
  /** OIDC RP-initiated logout: the logout service revokes the grants itself. */
  | 'rp_logout';

export interface SessionHooks {
  /** Called after sessions are revoked (Phase 4: revoke grants created under them + back-channel logout). */
  onSessionsRevoked?: (userId: string, handles: string[], reason: SessionRevocationReason) => Promise<void>;
  /**
   * Called after a sign-in created a session (Phase 6: new-device notices,
   * auto-cancel of a pending recovery on a second-factor sign-in). Failures
   * are the hook's own concern: they never fail the sign-in.
   */
  onSignedIn?: (session: SsoSession, meta: { ipAddress: string; userAgent: string; events: readonly AuthenticationEvent[] }) => Promise<void>;
}

export interface IDeviceParser {
  parse(userAgent: string): DeviceInfo;
}

export interface IGeoIpLookup {
  lookup(ipAddress: string): CoarseLocation | null;
}

export interface IssueSessionInput {
  user: { id: string; email: string; emailVerified: boolean };
  sessionClass: SessionClass;
  /** Factors presented during this sign-in (drive acr/amr/auth_time). */
  authEvents: readonly AuthenticationEvent[];
  ipAddress: string;
  userAgent: string;
  /** Secret of a session this browser already had: it is revoked (session rotation). */
  replaceSecret?: string | null;
  now?: Date;
}

export interface IssuedSession {
  /** 256-bit secret for the cookie. Never logged, never stored, never returned by APIs. */
  secret: string;
  session: SsoSession;
}

export type SessionValidation =
  | { valid: true; session: SsoSession }
  | { valid: false; reason: 'SESSION_NOT_FOUND' | 'SESSION_EXPIRED' | 'SESSION_INVALID' };

/** SHA-256 of the cookie secret: the only form in which the secret reaches storage. */
export function hashSessionSecret(secret: string): string {
  return createHash('sha256').update(secret, 'utf8').digest('hex');
}

function randomToken(bytes: number): string {
  return randomBytes(bytes).toString('base64url');
}

/** 256-bit base64url secret = 43 characters. */
const SECRET_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function looksLikeSessionSecret(value: string): boolean {
  return SECRET_PATTERN.test(value);
}

export class SessionService {
  constructor(
    private readonly store: ISsoSessionStore,
    private readonly policy: SessionClassPolicy,
    private readonly deps: {
      /** Durable revoke-all counter (users.session_version), read only on a Redis miss. */
      loadDurableVersion: (userId: string) => Promise<number | null>;
      /** Persists the durable copy after a bump (best effort; Redis stays authoritative). */
      saveDurableVersion?: (userId: string, version: number) => Promise<void>;
      device: IDeviceParser;
      geo: IGeoIpLookup;
      /** Transition window for pre-remediation Redis records (SESSION_LEGACY_RECORD_MIGRATION). */
      migrateLegacyRecords: boolean;
      /** Minimum interval between idle-expiry refreshes of one session. */
      touchIntervalMs?: number;
      hooks?: SessionHooks;
    },
  ) {}

  /** Merges hooks (each context installs its own). */
  setHooks(hooks: SessionHooks): void {
    this.deps.hooks = { ...this.deps.hooks, ...hooks };
  }

  lifetimesFor(sessionClass: SessionClass): { idleSeconds: number; absoluteSeconds: number } {
    return this.policy[sessionClass];
  }

  async issue(input: IssueSessionInput): Promise<IssuedSession> {
    const now = input.now ?? new Date();
    const { idleSeconds, absoluteSeconds } = this.policy[input.sessionClass];
    const secret = randomToken(32);
    const handle = `ses_${randomToken(16)}`;
    const version = await this.currentVersion(input.user.id);
    const idleExpiresAt = new Date(now.getTime() + Math.min(idleSeconds, absoluteSeconds) * 1000);
    const state: SsoSessionState = {
      core: {
        handle,
        userId: input.user.id,
        email: input.user.email,
        sessionClass: input.sessionClass,
        createdAt: now.toISOString(),
        absoluteExpiresAt: new Date(now.getTime() + absoluteSeconds * 1000).toISOString(),
        idleSeconds,
        sessionVersion: version ?? 0,
        userAgent: input.userAgent.slice(0, 512),
        ipAddress: input.ipAddress,
        device: this.deps.device.parse(input.userAgent),
        location: this.deps.geo.lookup(input.ipAddress),
      },
      auth: AuthenticationContext.fromSignIn(input.authEvents, now).toData(),
      emailVerified: input.user.emailVerified,
      lastSeenAt: now.toISOString(),
      idleExpiresAt: idleExpiresAt.toISOString(),
    };
    await this.store.create(hashSessionSecret(secret), state);

    // Session rotation: the browser's previous session (if any) ends now.
    if (input.replaceSecret) {
      const previous = await this.store.getBySecretHash(hashSessionSecret(input.replaceSecret));
      if (previous && previous.core.handle !== handle) {
        await this.revoke(previous.core.handle, 'rotation');
      }
    }
    const session = new SsoSession(state);
    await this.deps.hooks?.onSignedIn?.(session, { ipAddress: input.ipAddress, userAgent: input.userAgent, events: input.authEvents }).catch(() => undefined);
    return { secret, session };
  }

  /** Resolves a cookie secret into a live session (the only authenticating lookup). */
  async validate(secret: string, now: Date = new Date()): Promise<SessionValidation> {
    if (!looksLikeSessionSecret(secret) && !this.deps.migrateLegacyRecords) {
      return { valid: false, reason: 'SESSION_INVALID' };
    }
    const secretHash = hashSessionSecret(secret);
    let state = await this.store.getBySecretHash(secretHash);
    if (!state && this.deps.migrateLegacyRecords) {
      state = await this.migrateLegacyRecord(secret, secretHash, now);
    }
    if (!state) return { valid: false, reason: 'SESSION_NOT_FOUND' };

    const session = new SsoSession(state);
    if (session.isExpired(now)) {
      await this.store.revoke(session.handle);
      return { valid: false, reason: 'SESSION_EXPIRED' };
    }
    const version = await this.currentVersion(session.userId);
    if (version !== null && session.isRevokedByVersion(version)) {
      return { valid: false, reason: 'SESSION_INVALID' };
    }

    // Sliding idle refresh, bounded by the absolute lifetime (atomic in the store).
    await this.store.touch(secretHash, now.getTime(), this.deps.touchIntervalMs ?? 60_000);
    return { valid: true, session };
  }

  /** Records a step-up (new factor evidence) on the session. */
  async stepUp(secret: string, events: readonly AuthenticationEvent[], now: Date = new Date()): Promise<SsoSession | null> {
    const secretHash = hashSessionSecret(secret);
    const state = await this.store.getBySecretHash(secretHash);
    if (!state) return null;
    const auth = AuthenticationContext.fromData(state.auth).withStepUp(events, now).toData();
    await this.store.setAuthContext(secretHash, auth);
    return new SsoSession({ ...state, auth });
  }

  /**
   * Re-authentication of the SAME user in an existing session (OIDC
   * step-up, prompt=login, max_age): the factors are recorded, the handle
   * (and therefore `sid` and every grant bound to it) is kept, and the
   * cookie secret is rotated because the privilege level changed.
   */
  async reauthenticate(secret: string, events: readonly AuthenticationEvent[], now: Date = new Date()): Promise<IssuedSession | null> {
    const oldHash = hashSessionSecret(secret);
    const state = await this.store.getBySecretHash(oldHash);
    if (!state) return null;
    const auth = AuthenticationContext.fromData(state.auth).withStepUp(events, now).toData();
    await this.store.setAuthContext(oldHash, auth);
    const newSecret = randomToken(32);
    if (!(await this.store.rekey(oldHash, hashSessionSecret(newSecret)))) return null;
    return { secret: newSecret, session: new SsoSession({ ...state, auth }) };
  }

  /** Step-up by public handle (used where only the handle is known, e.g. legacy routes). */
  async stepUpByHandle(handle: string, events: readonly AuthenticationEvent[], now: Date = new Date()): Promise<SsoSession | null> {
    const found = await this.store.getByHandle(handle);
    if (!found) return null;
    const auth = AuthenticationContext.fromData(found.state.auth).withStepUp(events, now).toData();
    await this.store.setAuthContext(found.secretHash, auth);
    return new SsoSession({ ...found.state, auth });
  }

  /** Management lookup for revocation (legacy gRPC InvalidateSession): secret first, then handle. */
  async findBySecretOrHandle(value: string): Promise<SsoSession | null> {
    if (looksLikeSessionSecret(value)) {
      const state = await this.store.getBySecretHash(hashSessionSecret(value));
      if (state) return new SsoSession(state);
    }
    return value.startsWith('ses_') ? this.findByHandle(value) : null;
  }

  async findByHandle(handle: string): Promise<SsoSession | null> {
    const found = await this.store.getByHandle(handle);
    return found ? new SsoSession(found.state) : null;
  }

  async list(userId: string): Promise<SsoSession[]> {
    const now = new Date();
    return (await this.store.listForUser(userId)).map((s) => new SsoSession(s)).filter((s) => !s.isExpired(now));
  }

  async revoke(handle: string, reason: SessionRevocationReason): Promise<boolean> {
    const userId = await this.store.revoke(handle);
    if (!userId) return false;
    await this.deps.hooks?.onSessionsRevoked?.(userId, [handle], reason);
    return true;
  }

  /**
   * Revokes every session of the user (optionally keeping one) and bumps
   * the revoke-all version so any session missed by the index is dead too.
   * Returns the new version (persist it as the durable copy) and handles.
   */
  async revokeAll(
    userId: string,
    reason: SessionRevocationReason,
    options: { exceptHandle?: string } = {},
  ): Promise<{ handles: string[]; newVersion: number | null }> {
    let newVersion: number | null = null;
    if (!options.exceptHandle) {
      await this.currentVersion(userId); // make sure the counter exists before incrementing
      newVersion = await this.store.incrementUserVersion(userId);
      if (this.deps.saveDurableVersion) {
        await this.deps.saveDurableVersion(userId, newVersion).catch(() => undefined);
      }
    }
    const handles = await this.store.revokeAllForUser(userId, options.exceptHandle);
    if (handles.length > 0) await this.deps.hooks?.onSessionsRevoked?.(userId, handles, reason);
    return { handles, newVersion };
  }

  /**
   * Session rotation after a sensitive change (password, e-mail): every
   * session of the user ends (version bump) and the current browser gets a
   * fresh session with the same class and the factor evidence it already
   * had, plus whatever was just re-verified.
   */
  async rotateAfterSensitiveChange(input: {
    user: { id: string; email: string; emailVerified: boolean };
    currentHandle: string | null;
    reverifiedEvents: readonly AuthenticationEvent[];
    ipAddress: string;
    userAgent: string;
    reason: SessionRevocationReason;
  }): Promise<IssuedSession & { newVersion: number | null }> {
    const current = input.currentHandle ? await this.findByHandle(input.currentHandle) : null;
    const carried = current ? current.authentication.toData().events : [];
    const { newVersion } = await this.revokeAll(input.user.id, input.reason);
    const issued = await this.issue({
      user: input.user,
      sessionClass: current?.sessionClass === 'remembered' ? 'remembered' : 'standard',
      authEvents: [...carried, ...input.reverifiedEvents],
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });
    return { ...issued, newVersion };
  }

  async markEmailVerified(userId: string): Promise<void> {
    await this.store.markEmailVerified(userId);
  }

  /** Redis counter, re-seeded from the durable copy on a miss (Postgres only on a miss). */
  async currentVersion(userId: string): Promise<number | null> {
    const cached = await this.store.getUserVersion(userId);
    if (cached !== null) return cached;
    const durable = await this.deps.loadDurableVersion(userId);
    if (durable === null) return null;
    await this.store.seedUserVersion(userId, durable);
    return (await this.store.getUserVersion(userId)) ?? durable;
  }

  /**
   * Transition window (§7.1): a session created before the secret/handle
   * split is found under `session:{id}` where id == the cookie secret. It is
   * converted on first use: assigned a public handle and stored under the
   * hashed key with its remaining lifetime. Remove after one absolute
   * lifetime (30 days) by setting SESSION_LEGACY_RECORD_MIGRATION=false.
   */
  private async migrateLegacyRecord(secret: string, secretHash: string, now: Date): Promise<SsoSessionState | null> {
    const legacy = await this.store.takeLegacyRecord(secret);
    if (!legacy) return null;
    const state = this.fromLegacy(legacy, now);
    if (!state) return null;
    await this.store.create(secretHash, state);
    return state;
  }

  private fromLegacy(legacy: LegacySessionRecord, now: Date): SsoSessionState | null {
    const absolute = new Date(legacy.absoluteExpiresAt ?? legacy.expiresAt);
    const idleExpires = new Date(legacy.expiresAt);
    if (absolute <= now || idleExpires <= now) return null;
    const created = new Date(legacy.createdAt);
    const sessionClass: SessionClass = absolute.getTime() - created.getTime() > this.policy.standard.absoluteSeconds * 1000 ? 'remembered' : 'standard';
    const events: AuthenticationEvent[] = legacy.aal === 2 ? [{ method: 'password' }, { method: 'totp' }] : [{ method: 'password' }];
    const auth = AuthenticationContext.fromSignIn(events, new Date(legacy.authTime ?? legacy.createdAt)).toData();
    auth.lastStepUpAt = legacy.lastStepUpAt ?? null;
    const userAgent = legacy.userAgent ?? '';
    return {
      core: {
        handle: `ses_${randomToken(16)}`,
        userId: legacy.userId,
        email: legacy.email,
        sessionClass,
        createdAt: created.toISOString(),
        absoluteExpiresAt: absolute.toISOString(),
        idleSeconds: this.policy[sessionClass].idleSeconds,
        sessionVersion: legacy.sessionVersion ?? 0,
        userAgent,
        ipAddress: legacy.ipAddress ?? '',
        device: this.deps.device.parse(userAgent),
        location: legacy.ipAddress ? this.deps.geo.lookup(legacy.ipAddress) : null,
      },
      auth,
      emailVerified: legacy.emailVerified ?? false,
      lastSeenAt: (legacy.lastSeenAt ?? legacy.createdAt),
      idleExpiresAt: idleExpires.toISOString(),
    };
  }
}
