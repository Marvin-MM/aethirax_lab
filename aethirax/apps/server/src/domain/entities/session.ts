/**
 * Session entity — represents an active user session stored in Redis.
 * Session ID is generated with 256 bits of randomness.
 *
 * Two independent lifetimes are enforced (Priority 5):
 *  - expiresAt: sliding idle timeout, extended on activity via refresh().
 *  - absoluteExpiresAt: hard cap from creation, never extended. A session is
 *    valid only while BOTH are in the future.
 *
 * sessionVersion is stamped at creation from the current
 * user_session_version:{userId} Redis counter. Validation compares this
 * stored value against the live counter — bumping the counter is a O(1)
 * revoke-all that needs no per-session writes and no DB read on the hot
 * path (see redis-session.store.ts).
 */

export interface SessionData {
  sessionId: string;
  userId: string;
  email: string;
  emailVerified: boolean;
  userAgent: string;
  ipAddress: string;
  deviceInfo: string;
  createdAt: string; // ISO string for Redis storage
  lastSeenAt: string; // ISO string
  expiresAt: string; // ISO string — sliding idle timeout
  absoluteExpiresAt: string; // ISO string — hard cap, never extended
  sessionVersion: number;
  /** Authenticator Assurance Level: 1 = password-only, 2 = MFA-satisfied. */
  aal: 1 | 2;
  authTime: string; // ISO string — when primary authentication happened
  lastStepUpAt: string | null; // ISO string — when step-up last succeeded
}

export class Session {
  readonly sessionId: string;
  readonly userId: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly userAgent: string;
  readonly ipAddress: string;
  readonly deviceInfo: string;
  readonly createdAt: Date;
  readonly lastSeenAt: Date;
  readonly expiresAt: Date;
  readonly absoluteExpiresAt: Date;
  readonly sessionVersion: number;
  readonly aal: 1 | 2;
  readonly authTime: Date;
  readonly lastStepUpAt: Date | null;

  constructor(data: SessionData) {
    this.sessionId = data.sessionId;
    this.userId = data.userId;
    this.email = data.email;
    this.emailVerified = data.emailVerified ?? false;
    this.userAgent = data.userAgent;
    this.ipAddress = data.ipAddress;
    this.deviceInfo = data.deviceInfo;
    this.createdAt = new Date(data.createdAt);
    this.lastSeenAt = new Date(data.lastSeenAt);
    this.expiresAt = new Date(data.expiresAt);
    this.absoluteExpiresAt = new Date(data.absoluteExpiresAt ?? data.expiresAt);
    this.sessionVersion = data.sessionVersion ?? 0;
    this.aal = data.aal ?? 1;
    this.authTime = new Date(data.authTime ?? data.createdAt);
    this.lastStepUpAt = data.lastStepUpAt ? new Date(data.lastStepUpAt) : null;
  }

  static create(params: {
    userId: string;
    email: string;
    emailVerified?: boolean;
    userAgent: string;
    ipAddress: string;
    ttlSeconds: number;
    /** Hard absolute lifetime in seconds, independent of idle TTL. Default 30 days. */
    absoluteTtlSeconds?: number;
    sessionVersion?: number;
    aal?: 1 | 2;
    lastStepUpAt?: Date | null;
  }): Session {
    const sessionId = generateSessionId();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + params.ttlSeconds * 1000);
    const absoluteTtlSeconds = params.absoluteTtlSeconds ?? 30 * 24 * 60 * 60;
    const absoluteExpiresAt = new Date(now.getTime() + absoluteTtlSeconds * 1000);

    return new Session({
      sessionId,
      userId: params.userId,
      email: params.email,
      emailVerified: params.emailVerified ?? false,
      userAgent: params.userAgent,
      ipAddress: params.ipAddress,
      deviceInfo: parseDeviceInfo(params.userAgent),
      createdAt: now.toISOString(),
      lastSeenAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      absoluteExpiresAt: absoluteExpiresAt.toISOString(),
      sessionVersion: params.sessionVersion ?? 0,
      aal: params.aal ?? 1,
      authTime: now.toISOString(),
      lastStepUpAt: params.lastStepUpAt ? params.lastStepUpAt.toISOString() : null,
    });
  }

  /** True if either the idle timeout or the absolute lifetime has elapsed. */
  isExpired(): boolean {
    const now = new Date();
    return now > this.expiresAt || now > this.absoluteExpiresAt;
  }

  /** True if the session's stamped version no longer matches the live counter. */
  isRevokedByVersion(currentVersion: number): boolean {
    return this.sessionVersion !== currentVersion;
  }

  toRedisData(): SessionData {
    return {
      sessionId: this.sessionId,
      userId: this.userId,
      email: this.email,
      emailVerified: this.emailVerified,
      userAgent: this.userAgent,
      ipAddress: this.ipAddress,
      deviceInfo: this.deviceInfo,
      createdAt: this.createdAt.toISOString(),
      lastSeenAt: this.lastSeenAt.toISOString(),
      expiresAt: this.expiresAt.toISOString(),
      absoluteExpiresAt: this.absoluteExpiresAt.toISOString(),
      sessionVersion: this.sessionVersion,
      aal: this.aal,
      authTime: this.authTime.toISOString(),
      lastStepUpAt: this.lastStepUpAt ? this.lastStepUpAt.toISOString() : null,
    };
  }

  withUpdatedLastSeen(): Session {
    return new Session({
      ...this.toRedisData(),
      lastSeenAt: new Date().toISOString(),
    });
  }

  withStepUp(): Session {
    return new Session({
      ...this.toRedisData(),
      lastStepUpAt: new Date().toISOString(),
    });
  }
}

/**
 * Generates a cryptographically random session ID.
 * 32 random bytes = 256 bits of entropy, base64url-encoded.
 */
function generateSessionId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

/**
 * Parses a minimal device description from the User-Agent string.
 * This is stored in the session for the "active sessions" list.
 */
function parseDeviceInfo(userAgent: string): string {
  if (!userAgent) return 'Unknown device';

  // Simple heuristic — not meant to be comprehensive
  if (/iPhone|iPad|iPod/.test(userAgent)) return 'iOS device';
  if (/Android/.test(userAgent)) return 'Android device';
  if (/Windows/.test(userAgent)) return 'Windows device';
  if (/Macintosh|Mac OS X/.test(userAgent)) return 'Mac device';
  if (/Linux/.test(userAgent)) return 'Linux device';
  return 'Unknown device';
}
