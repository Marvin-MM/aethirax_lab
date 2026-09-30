/**
 * Security lockdown (§10.2, §10.3): what "this wasn't me" and an e-mail
 * change revert do to an account.
 *
 *   1. every SSO session ends (Redis version bump) and every OIDC grant is
 *      revoked (back-channel logout to the apps);
 *   2. `credential_reset_required` is set — the next sign-in must set a new
 *      password and review the second factors before anything completes;
 *   3. a pending e-mail change and an active Path B recovery are cancelled;
 *   4. a critical audit event and the `user.security_lockdown` product event.
 *
 * Sessions are revoked first: they are the live access. The steps span
 * Redis and PostgreSQL, so they cannot share one database transaction; each
 * is idempotent, and the audit event records the outcome.
 */
import type { SessionService } from '../../session/application/session.service.js';
import type { IProductEventPublisher } from '../../events/ports/product-events.port.js';
import type { IRecoveryRequestRepository } from '../ports/recovery.ports.js';
import type { IAuditLogRepository, IUserRepository } from '../../../ports/outbound/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

/** Revokes a user's OIDC grants (implemented by the OIDC context). */
export interface IUserGrantRevoker {
  revokeForUser(userId: string, reason: 'security_lockdown' | 'account_deleted' | 'credential_change'): Promise<unknown>;
}

export type LockdownCause = 'security_report' | 'email_revert';

export class AccountLockdownService {
  constructor(
    private readonly deps: {
      users: IUserRepository;
      sessions: SessionService;
      grants: IUserGrantRevoker;
      recoveries: IRecoveryRequestRepository;
      events: IProductEventPublisher;
      audit: IAuditLogRepository;
    },
  ) {}

  async lockdown(userId: string, cause: LockdownCause, meta: { ipAddress: string; userAgent: string }, now: Date = new Date()): Promise<void> {
    const { handles } = await this.deps.sessions.revokeAll(userId, 'security_lockdown');
    // Grants outlive session idle expiry: revoke those not tied to a live session too.
    await this.deps.grants.revokeForUser(userId, 'security_lockdown');
    await this.deps.users.update(userId, { credentialResetRequired: true, pendingEmail: null });
    const recovery = await this.deps.recoveries.findActiveForUser(userId);
    if (recovery) await this.deps.recoveries.transition(recovery.id, ['pending_wait', 'ready'], 'cancelled', { cancelReason: `lockdown:${cause}`, at: now });

    await this.deps.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.SECURITY_LOCKDOWN,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'critical',
      metadata: { cause, sessionsRevoked: handles.length, recoveryCancelled: recovery?.id ?? null },
    });
    await this.deps.events.publish({ type: 'user.security_lockdown', userId, occurredAt: now, data: { cause } });
  }
}
