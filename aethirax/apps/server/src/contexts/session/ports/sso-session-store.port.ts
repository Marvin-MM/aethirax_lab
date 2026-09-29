import type { AuthenticationContextData } from '../../credential/domain/authentication-context.js';
import type { SsoSessionState } from '../domain/sso-session.js';

/** Pre-remediation session record (Redis JSON under `session:{id}`, where id == the cookie secret). */
export interface LegacySessionRecord {
  sessionId: string;
  userId: string;
  email: string;
  emailVerified?: boolean;
  userAgent?: string;
  ipAddress?: string;
  createdAt: string;
  lastSeenAt?: string;
  expiresAt: string;
  absoluteExpiresAt?: string;
  sessionVersion?: number;
  aal?: 1 | 2;
  authTime?: string;
  lastStepUpAt?: string | null;
}

export interface ISsoSessionStore {
  create(secretHash: string, state: SsoSessionState): Promise<void>;
  getBySecretHash(secretHash: string): Promise<SsoSessionState | null>;
  /** Management lookup by public handle. Never used to authenticate. */
  getByHandle(handle: string): Promise<{ secretHash: string; state: SsoSessionState } | null>;
  /**
   * Sliding idle refresh, capped by the absolute expiry. Skipped when the
   * session was touched less than `minIntervalMs` ago (bounds write load).
   * Returns false when the session is gone or already expired.
   */
  touch(secretHash: string, nowMs: number, minIntervalMs: number): Promise<boolean>;
  setAuthContext(secretHash: string, auth: AuthenticationContextData): Promise<void>;
  /**
   * Moves a live session to a new secret hash, keeping its handle, indexes
   * and expiry (secret rotation on privilege change). False when it is gone.
   */
  rekey(oldSecretHash: string, newSecretHash: string): Promise<boolean>;
  /** Removes the session; returns its user id, or null when it did not exist. */
  revoke(handle: string): Promise<string | null>;
  /** Removes every session of the user; returns the revoked handles. */
  revokeAllForUser(userId: string, exceptHandle?: string): Promise<string[]>;
  listForUser(userId: string): Promise<SsoSessionState[]>;
  markEmailVerified(userId: string): Promise<void>;

  getUserVersion(userId: string): Promise<number | null>;
  seedUserVersion(userId: string, version: number): Promise<void>;
  incrementUserVersion(userId: string): Promise<number>;

  /** Transition window: atomically removes and returns a pre-remediation record, if any. */
  takeLegacyRecord(legacySessionId: string): Promise<LegacySessionRecord | null>;
}
