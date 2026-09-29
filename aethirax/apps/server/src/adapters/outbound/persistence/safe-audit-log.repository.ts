/**
 * Decorator around IAuditLogRepository that makes `create` non-throwing.
 *
 * Every use case emits audit events fire-and-forget (`void this.auditRepo
 * .create(...)`) so a slow audit write never blocks the auth path. But
 * main.ts (correctly) crashes the process on any unhandled promise
 * rejection — so with the raw Prisma repository, a transient DB error on
 * one of those un-awaited audit writes would take down the whole service.
 * This decorator catches and logs the failure instead, returning a
 * synthetic AuditLog built from the input so awaited call sites keep
 * working. Audit writes are best-effort by design; authentication outcomes
 * must never depend on them, and losing one row is preferable to losing
 * the service.
 */
import type {
  IAuditLogRepository, CreateAuditLogInput, ListAuditLogsParams, AuditLogListItem,
} from '../../../ports/outbound/index.js';
import { AuditLog } from '../../../domain/entities/index.js';
import { logger } from '../../../infrastructure/logger.js';
import { recordAuditFailure } from '../../../infrastructure/observability/audit-failure-stats.js';

export { getAuditFailureStats, resetAuditFailureStatsForTests } from '../../../infrastructure/observability/audit-failure-stats.js';

export class SafeAuditLogRepository implements IAuditLogRepository {
  constructor(private readonly inner: IAuditLogRepository) {}

  async create(input: CreateAuditLogInput): Promise<AuditLog> {
    try {
      return await this.inner.create(input);
    } catch (err) {
      recordAuditFailure(input);
      logger.error(
        {
          err,
          eventType: input.eventType,
          userId: input.userId,
          requestId: input.requestId,
          actorType: input.actorType,
          serviceCallerIdentity: input.serviceCallerIdentity,
        },
        '[Audit] Failed to persist audit event (best-effort write dropped)',
      );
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
  }

  findByUserId(userId: string, limit?: number): Promise<AuditLog[]> {
    return this.inner.findByUserId(userId, limit);
  }

  // Reads are not best-effort: a failed read must surface as an error, not as
  // an empty audit trail that reads like "nothing happened".
  listRecent(params: ListAuditLogsParams): Promise<{ items: AuditLogListItem[]; total: number }> {
    return this.inner.listRecent(params);
  }
}
