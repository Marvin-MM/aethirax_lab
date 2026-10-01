/**
 * Account deletion (§10.4; Uganda DPPA 2019 and general data-protection
 * practice).
 *
 * - Soft delete (hosted UI, step-up): `deletion_scheduled`, hard delete after
 *   30 days; every session and grant revoked; `user.deletion_scheduled`.
 * - Restore: correct credentials plus a second factor (where enrolled) in a
 *   hosted sign-in offer "restore my account", which cancels the deletion.
 * - Hard delete (idempotent job): credential, identity, session, grant,
 *   recovery and pending-change rows and the user row are deleted; audit
 *   history and terms acceptances remain (FK-free); the audit subject map
 *   entry is pseudonymised; `user.deleted`. The address can be reused.
 */
import type { SessionService } from '../../session/application/session.service.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';
import type { IProductEventPublisher } from '../../events/ports/product-events.port.js';
import type { IUserLifecycleRepository } from '../ports/recovery.ports.js';
import type { IUserGrantRevoker } from './account-lockdown.service.js';
import type { IAuditLogRepository, IAuditSubjectMapRepository, IUserRepository } from '../../../ports/outbound/index.js';
import { NotFoundError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import { immediateUnitOfWork, type IUnitOfWork } from '../../platform/ports/unit-of-work.port.js';

export const DELETION_GRACE_DAYS = 30;

interface Meta {
  ipAddress: string;
  userAgent: string;
}

export class AccountDeletionService {
  constructor(
    private readonly deps: {
      users: IUserRepository;
      lifecycle: IUserLifecycleRepository;
      sessions: SessionService;
      grants: IUserGrantRevoker;
      notifier: ISecurityNotifier;
      events: IProductEventPublisher;
      auditSubjects: IAuditSubjectMapRepository;
      audit: IAuditLogRepository;
      /** Removes Redis state of a deleted user (session version counter). */
      purgeUserCache: (userId: string) => Promise<void>;
      uow?: IUnitOfWork;
    },
  ) {}

  private get uow(): IUnitOfWork {
    return this.deps.uow ?? immediateUnitOfWork;
  }

  /** Callers enforce the fresh step-up. */
  schedule(userId: string, meta: Meta, now: Date = new Date()): Promise<Date> {
    return this.uow.run(() => this.scheduleInUnitOfWork(userId, meta, now));
  }

  private async scheduleInUnitOfWork(userId: string, meta: Meta, now: Date): Promise<Date> {
    const user = await this.deps.users.findById(userId);
    if (!user) throw new NotFoundError('User');
    const hardDeleteAfter = new Date(now.getTime() + DELETION_GRACE_DAYS * 24 * 60 * 60 * 1000);
    await this.deps.users.update(userId, { status: 'deletion_scheduled', deletionScheduledAt: now, hardDeleteAfter });
    await this.deps.sessions.revokeAll(userId, 'account_state_change');
    await this.deps.grants.revokeForUser(userId, 'account_deleted');
    const eventId = crypto.randomUUID();
    void this.deps.audit.create({
      id: eventId,
      userId,
      eventType: AuditEventType.ACCOUNT_DELETION_SCHEDULED,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      severity: 'warning',
      metadata: { hardDeleteAfter: hardDeleteAfter.toISOString() },
    });
    await this.deps.notifier.notify({
      type: 'deletion_scheduled',
      userId,
      recipients: [user.email],
      occurredAt: now,
      eventId,
      details: { ipAddress: meta.ipAddress, availableAt: hardDeleteAfter.toISOString() },
    });
    await this.deps.events.publish({ type: 'user.deletion_scheduled', userId, occurredAt: now, data: { hardDeleteAfter: hardDeleteAfter.toISOString() } });
    return hardDeleteAfter;
  }

  /** "Restore my account" after credentials (+ second factor) in a hosted sign-in. */
  restore(userId: string, meta: Meta, now: Date = new Date()): Promise<void> {
    return this.uow.run(() => this.restoreInUnitOfWork(userId, meta, now));
  }

  private async restoreInUnitOfWork(userId: string, meta: Meta, now: Date): Promise<void> {
    const user = await this.deps.users.findById(userId);
    if (!user || user.status !== 'deletion_scheduled') return;
    await this.deps.users.update(userId, { status: 'active', deletionScheduledAt: null, hardDeleteAfter: null });
    const eventId = crypto.randomUUID();
    void this.deps.audit.create({ id: eventId, userId, eventType: AuditEventType.ACCOUNT_RESTORED, ipAddress: meta.ipAddress, userAgent: meta.userAgent, severity: 'warning' });
    await this.deps.notifier.notify({ type: 'account_restored', userId, recipients: [user.email], occurredAt: now, eventId, details: { ipAddress: meta.ipAddress } });
    await this.deps.events.publish({ type: 'user.deletion_cancelled', userId, occurredAt: now });
  }

  /** Scheduled job: hard-deletes every account whose grace period is over. Idempotent. */
  async hardDeleteDue(now: Date = new Date()): Promise<number> {
    let deleted = 0;
    for (const userId of await this.deps.lifecycle.findDueForHardDelete(now, 100)) {
      // Deletion, pseudonymisation and `user.deleted` commit together (§12.1).
      const done = await this.uow.run(async () => {
        // The grants that define who hears about this user go with the user row.
        const audience = await this.deps.events.audienceFor?.(userId);
        if (!(await this.deps.lifecycle.hardDelete(userId, now))) return false;
        await this.deps.auditSubjects.pseudonymize(userId);
        await this.deps.audit.create({
          id: crypto.randomUUID(),
          userId,
          eventType: AuditEventType.ACCOUNT_HARD_DELETED,
          ipAddress: 'system',
          userAgent: 'aethirax',
          actorType: 'system',
          severity: 'warning',
        });
        await this.deps.events.publish({ type: 'user.deleted', userId, occurredAt: now, ...(audience && { audience }) });
        return true;
      });
      if (!done) continue;
      deleted++;
      await this.deps.purgeUserCache(userId).catch(() => undefined);
    }
    return deleted;
  }
}
