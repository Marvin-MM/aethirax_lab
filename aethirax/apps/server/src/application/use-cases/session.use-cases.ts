/**
 * Logout use case — revokes current session from Redis, clears cookie.
 */
import type { ISessionStore, IAuditLogRepository, IUserRepository } from '../../ports/outbound/index.js';
import { AuditEventType } from '../../shared/types/index.js';
import { bestEffort } from '../shared/best-effort.js';

export interface LogoutInput {
  sessionId: string;
  userId: string;
  ipAddress: string;
  userAgent: string;
  /** Set when a service (not the user) initiated the revocation, e.g. over gRPC. */
  serviceCaller?: { identity: string | null };
}

function actorFields(input: LogoutInput): { actorType?: 'service'; serviceCallerIdentity?: string } {
  if (!input.serviceCaller) return {};
  return {
    actorType: 'service',
    ...(input.serviceCaller.identity && { serviceCallerIdentity: input.serviceCaller.identity }),
  };
}

export class LogoutUseCase {
  constructor(
    private readonly sessionStore: ISessionStore,
    private readonly auditRepo: IAuditLogRepository,
  ) {}

  async execute(input: LogoutInput): Promise<void> {
    await this.sessionStore.revoke(input.sessionId, input.userId);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: input.userId,
      eventType: AuditEventType.LOGOUT,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
    });
  }
}

/**
 * Logout-all use case — revokes all known sessions for a user AND bumps the
 * session_version counter (Priority 5), so even a session this service
 * doesn't have a sorted-set reference for (a stale write, a missed index
 * update) still fails validation on its next use. One Redis write, no DB
 * read on the validation hot path; the DB column is updated only for
 * cold-start recovery, never for enforcement.
 */
export class LogoutAllUseCase {
  constructor(
    private readonly sessionStore: ISessionStore,
    private readonly auditRepo: IAuditLogRepository,
    private readonly userRepo: IUserRepository,
  ) {}

  async execute(input: LogoutInput): Promise<number> {
    const [revokedCount, newVersion] = await Promise.all([
      this.sessionStore.revokeAll(input.userId),
      this.sessionStore.incrementUserSessionVersion(input.userId),
    ]);

    bestEffort(this.userRepo.update(input.userId, { sessionVersion: newVersion }));

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: input.userId,
      eventType: AuditEventType.ALL_SESSIONS_REVOKED,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { revokedCount },
      ...actorFields(input),
    });
    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: input.userId,
      eventType: AuditEventType.SESSION_VERSION_INCREMENTED,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { newVersion },
      ...actorFields(input),
    });

    return revokedCount;
  }
}

/**
 * Revoke a specific session (by session owner only).
 */
export class RevokeSessionUseCase {
  constructor(
    private readonly sessionStore: ISessionStore,
    private readonly auditRepo: IAuditLogRepository,
  ) {}

  async execute(params: {
    sessionIdToRevoke: string;
    requestingUserId: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const session = await this.sessionStore.findById(params.sessionIdToRevoke);

    if (!session || session.userId !== params.requestingUserId) {
      // Return silently — don't reveal whether session exists
      return;
    }

    await this.sessionStore.revoke(params.sessionIdToRevoke, params.requestingUserId);

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.requestingUserId,
      eventType: AuditEventType.SESSION_REVOKED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { revokedSessionId: params.sessionIdToRevoke },
    });
  }
}

/**
 * List all active sessions for a user.
 */
import type { SessionInfo } from '../../shared/types/index.js';

export class ListSessionsUseCase {
  constructor(private readonly sessionStore: ISessionStore) {}

  async execute(params: {
    userId: string;
    currentSessionId: string;
  }): Promise<SessionInfo[]> {
    const sessions = await this.sessionStore.listByUserId(params.userId);

    return sessions.map((s) => ({
      sessionId: s.sessionId,
      userAgent: s.userAgent,
      ipAddress: s.ipAddress,
      maskedIp: maskIpAddress(s.ipAddress),
      createdAt: s.createdAt,
      lastSeenAt: s.lastSeenAt,
      expiresAt: s.expiresAt,
      isCurrent: s.sessionId === params.currentSessionId,
    }));
  }
}

/**
 * Refresh session TTL (sliding window expiry).
 */
export class RefreshSessionUseCase {
  constructor(private readonly sessionStore: ISessionStore) {}

  async execute(params: {
    sessionId: string;
    newTtlSeconds: number;
  }): Promise<void> {
    await this.sessionStore.refresh(params.sessionId, params.newTtlSeconds);
  }
}

/**
 * Masks the last segment of an IP address for privacy.
 * IPv4: 192.168.1.xxx → 192.168.1.***
 * IPv6: partial masking
 */
function maskIpAddress(ip: string): string {
  if (ip.includes('.')) {
    const parts = ip.split('.');
    parts[parts.length - 1] = '***';
    return parts.join('.');
  }
  if (ip.includes(':')) {
    const parts = ip.split(':');
    return parts.slice(0, 4).join(':') + ':****:****:****:****';
  }
  return '***.***.***.**';
}
