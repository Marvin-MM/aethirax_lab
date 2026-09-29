import { beforeEach, describe, expect, it } from 'bun:test';
import { SafeAuditLogRepository, getAuditFailureStats, resetAuditFailureStatsForTests } from '../../../src/adapters/outbound/persistence/safe-audit-log.repository.js';
import { AuditEventType } from '../../../src/shared/types/index.js';
import type { IAuditLogRepository } from '../../../src/ports/outbound/index.js';

describe('SafeAuditLogRepository', () => {
  beforeEach(() => {
    resetAuditFailureStatsForTests();
  });

  it('drops failed best-effort audit writes without throwing and records visibility counters', async () => {
    const inner: IAuditLogRepository = {
      create: async () => {
        throw new Error('database unavailable');
      },
      findByUserId: async () => [],
      listRecent: async () => ({ items: [], total: 0 }),
    };
    const repo = new SafeAuditLogRepository(inner);

    const result = await repo.create({
      id: 'audit-1',
      userId: 'user-1',
      eventType: AuditEventType.SIGNUP,
      ipAddress: '127.0.0.1',
      userAgent: 'test',
      requestId: 'request-1',
    });
    const stats = getAuditFailureStats();

    expect(result.id).toBe('audit-1');
    expect(stats.total).toBe(1);
    expect(stats.byEventType[AuditEventType.SIGNUP]).toBe(1);
    expect(stats.lastFailureAt).toBeString();
  });
});
