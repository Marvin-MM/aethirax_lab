/**
 * Session management use cases for the legacy direct-auth API: logout,
 * logout-all, revoke one session, list sessions, refresh.
 *
 * Sessions are identified to clients only by their public HANDLE — never by
 * the cookie secret (§7.1). IP addresses are masked in all output.
 */
import type { IAuditLogRepository } from '../../ports/outbound/index.js';
import type { SessionService } from '../../contexts/session/application/session.service.js';
import { maskIp } from '../../contexts/session/domain/device.js';
import { AuditEventType } from '../../shared/types/index.js';
import type { SessionInfo } from '../../shared/types/index.js';
import type { ISecurityNotifier } from '../../contexts/notification/ports/security-notifier.port.js';

export interface LogoutInput {
  /** Public handle of the session making the request. */
  sessionHandle: string;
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
    private readonly sessions: SessionService,
    private readonly auditRepo: IAuditLogRepository,
  ) {}

  async execute(input: LogoutInput): Promise<void> {
    await this.sessions.revoke(input.sessionHandle, 'logout');
    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: input.userId,
      eventType: AuditEventType.LOGOUT,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { sessionHandle: input.sessionHandle },
    });
  }
}

/**
 * Revoke every session of the user (and bump the revoke-all version so no
 * session missed by the index survives).
 */
export class LogoutAllUseCase {
  constructor(
    private readonly sessions: SessionService,
    private readonly auditRepo: IAuditLogRepository,
    private readonly notifier?: ISecurityNotifier,
    private readonly userEmail?: (userId: string) => Promise<string | null>,
  ) {}

  async execute(input: LogoutInput): Promise<number> {
    const { handles, newVersion } = await this.sessions.revokeAll(
      input.userId,
      input.serviceCaller ? 'service_revoked' : 'logout_all',
    );

    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: input.userId,
      eventType: AuditEventType.ALL_SESSIONS_REVOKED,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { revokedCount: handles.length },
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
    const email = this.notifier && this.userEmail ? await this.userEmail(input.userId) : null;
    if (email) {
      await this.notifier!.notify({ type: 'all_sessions_revoked', userId: input.userId, recipients: [email], occurredAt: new Date(), eventId: crypto.randomUUID(), details: { ipAddress: input.ipAddress } });
    }

    return handles.length;
  }
}

/**
 * Revoke one of the caller's own sessions by public handle.
 */
export class RevokeSessionUseCase {
  constructor(
    private readonly sessions: SessionService,
    private readonly auditRepo: IAuditLogRepository,
  ) {}

  async execute(params: {
    sessionHandle: string;
    requestingUserId: string;
    ipAddress: string;
    userAgent: string;
  }): Promise<void> {
    const session = await this.sessions.findByHandle(params.sessionHandle);
    // Silently ignore other users' sessions: never reveal whether a handle exists.
    if (!session || session.userId !== params.requestingUserId) return;

    await this.sessions.revoke(params.sessionHandle, 'user_revoked');
    void this.auditRepo.create({
      id: crypto.randomUUID(),
      userId: params.requestingUserId,
      eventType: AuditEventType.SESSION_REVOKED,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      metadata: { sessionHandle: params.sessionHandle },
    });
  }
}

/**
 * List the caller's active sessions. `sessionId` carries the public handle
 * (the legacy field name is kept for compatibility — it never was, and never
 * will be again, the authenticating secret).
 */
export class ListSessionsUseCase {
  constructor(private readonly sessions: SessionService) {}

  async execute(params: { userId: string; currentSessionHandle: string }): Promise<SessionInfo[]> {
    const sessions = await this.sessions.list(params.userId);
    return sessions.map((s) => {
      const masked = maskIp(s.state.core.ipAddress);
      return {
        sessionId: s.handle,
        userAgent: s.state.core.userAgent,
        ipAddress: masked,
        maskedIp: masked,
        device: s.state.core.device.label,
        sessionClass: s.sessionClass,
        createdAt: s.createdAt,
        lastSeenAt: s.lastSeenAt,
        expiresAt: s.idleExpiresAt,
        isCurrent: s.handle === params.currentSessionHandle,
      };
    });
  }
}
