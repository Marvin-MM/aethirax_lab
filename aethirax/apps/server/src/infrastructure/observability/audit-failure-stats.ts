import type { CreateAuditLogInput } from '../../ports/outbound/index.js';

export interface AuditFailureStats {
  total: number;
  byEventType: Record<string, number>;
  lastFailureAt: string | null;
}

const auditFailureStats: AuditFailureStats = {
  total: 0,
  byEventType: {},
  lastFailureAt: null,
};

export function getAuditFailureStats(): AuditFailureStats {
  return {
    total: auditFailureStats.total,
    byEventType: { ...auditFailureStats.byEventType },
    lastFailureAt: auditFailureStats.lastFailureAt,
  };
}

export function resetAuditFailureStatsForTests(): void {
  auditFailureStats.total = 0;
  auditFailureStats.byEventType = {};
  auditFailureStats.lastFailureAt = null;
}

export function recordAuditFailure(input: CreateAuditLogInput): void {
  const eventType = input.eventType;
  auditFailureStats.total += 1;
  auditFailureStats.byEventType[eventType] = (auditFailureStats.byEventType[eventType] ?? 0) + 1;
  auditFailureStats.lastFailureAt = new Date().toISOString();
}
