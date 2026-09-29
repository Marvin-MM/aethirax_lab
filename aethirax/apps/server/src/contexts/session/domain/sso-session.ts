/**
 * SSO session (§7). The browser holds a 256-bit SECRET (cookie); storage is
 * keyed by SHA-256(secret), so a storage dump or log line never contains a
 * usable credential. Every session also has a random, NON-secret public
 * HANDLE used in APIs, audit logs, the `sid` claim and UIs. The handle can
 * never be used to authenticate.
 */
import type { AuthenticationContextData } from '../../credential/domain/authentication-context.js';
import { AuthenticationContext } from '../../credential/domain/authentication-context.js';
import type { SessionClass } from './session-class.js';
import type { CoarseLocation, DeviceInfo } from './device.js';

/** Immutable facts fixed at creation. */
export interface SsoSessionCore {
  handle: string;
  userId: string;
  /** Snapshot for the legacy gRPC contract; authoritative e-mail lives in the users table. */
  email: string;
  sessionClass: SessionClass;
  createdAt: string;
  absoluteExpiresAt: string;
  idleSeconds: number;
  /** Revoke-all counter value at creation. */
  sessionVersion: number;
  userAgent: string;
  ipAddress: string;
  device: DeviceInfo;
  location: CoarseLocation | null;
}

export interface SsoSessionState {
  core: SsoSessionCore;
  auth: AuthenticationContextData;
  emailVerified: boolean;
  lastSeenAt: string;
  idleExpiresAt: string;
}

export class SsoSession {
  constructor(readonly state: SsoSessionState) {}

  get handle(): string { return this.state.core.handle; }
  get userId(): string { return this.state.core.userId; }
  get email(): string { return this.state.core.email; }
  get emailVerified(): boolean { return this.state.emailVerified; }
  get sessionClass(): SessionClass { return this.state.core.sessionClass; }
  get sessionVersion(): number { return this.state.core.sessionVersion; }
  get createdAt(): Date { return new Date(this.state.core.createdAt); }
  get lastSeenAt(): Date { return new Date(this.state.lastSeenAt); }
  get idleExpiresAt(): Date { return new Date(this.state.idleExpiresAt); }
  get absoluteExpiresAt(): Date { return new Date(this.state.core.absoluteExpiresAt); }
  get authentication(): AuthenticationContext { return AuthenticationContext.fromData(this.state.auth); }

  isExpired(now: Date = new Date()): boolean {
    return now >= this.idleExpiresAt || now >= this.absoluteExpiresAt;
  }

  isRevokedByVersion(currentVersion: number): boolean {
    return this.state.core.sessionVersion !== currentVersion;
  }
}
