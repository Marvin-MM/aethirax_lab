/**
 * Audit writes and the unit of work.
 *
 * Inside a unit of work, audit rows are written after the commit: a change
 * that rolls back leaves no audit row claiming it happened, the transaction
 * never holds the audit hash-chain lock (§14.4), and fire-and-forget audit
 * calls cannot run against a transaction that has already closed. Outside a
 * unit of work, writes go straight through.
 */
import type {
  AuditLogListItem, CreateAuditLogInput, IAuditLogRepository, ListAuditLogsParams,
} from '../../../ports/outbound/index.js';
import { AuditLog } from '../../../domain/entities/index.js';
import type { IUnitOfWork } from '../../../contexts/platform/ports/unit-of-work.port.js';

export class UnitOfWorkAuditLogRepository implements IAuditLogRepository {
  constructor(
    private readonly inner: IAuditLogRepository,
    private readonly uow: IUnitOfWork,
  ) {}

  async create(input: CreateAuditLogInput): Promise<AuditLog> {
    if (!this.uow.isActive()) return this.inner.create(input);
    await this.uow.afterCommit(() => this.inner.create(input));
    return new AuditLog({
      id: input.id,
      userId: input.userId,
      eventType: input.eventType as string,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: (input.metadata as Record<string, unknown> | undefined) ?? null,
      createdAt: new Date(),
    });
  }

  findByUserId(userId: string, limit?: number): Promise<AuditLog[]> {
    return this.inner.findByUserId(userId, limit);
  }

  listRecent(params: ListAuditLogsParams): Promise<{ items: AuditLogListItem[]; total: number }> {
    return this.inner.listRecent(params);
  }
}
