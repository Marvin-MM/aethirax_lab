import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { DeadLetterView, IAdminQueries, RecoveryRequestView, SecurityReportView } from '../../ports/admin-queries.port.js';

export class PrismaAdminQueries implements IAdminQueries {
  constructor(private readonly prisma: PrismaClientType) {}

  async listSecurityReports(status: 'open' | 'reviewed' | null, limit: number): Promise<SecurityReportView[]> {
    const rows = await this.prisma.securityReport.findMany({ where: status ? { status } : {}, orderBy: { created_at: 'desc' }, take: limit });
    return rows.map((r) => ({
      id: r.id, userId: r.user_id, notificationType: r.notification_type, status: r.status, createdAt: r.created_at,
      createdIp: r.created_ip, reviewedAt: r.reviewed_at, reviewedBy: r.reviewed_by, reviewNotes: r.review_notes,
    }));
  }

  async reviewSecurityReport(id: string, reviewerId: string, notes: string): Promise<boolean> {
    const result = await this.prisma.securityReport.updateMany({
      where: { id, status: 'open' },
      data: { status: 'reviewed', reviewed_at: new Date(), reviewed_by: reviewerId, review_notes: notes },
    });
    return result.count === 1;
  }

  async listRecoveryRequests(filter: { channel?: string; status?: string }, limit: number): Promise<RecoveryRequestView[]> {
    const rows = await this.prisma.accountRecoveryRequest.findMany({
      where: {
        ...(filter.channel && { channel: filter.channel as never }),
        ...(filter.status && { status: filter.status as never }),
      },
      orderBy: { requested_at: 'desc' },
      take: limit,
    });
    return rows.map((r) => ({ id: r.id, userId: r.user_id, status: r.status, channel: r.channel, requestedAt: r.requested_at, availableAt: r.available_at, createdIp: r.created_ip }));
  }

  async findRecoveryRequest(id: string): Promise<RecoveryRequestView | null> {
    const r = await this.prisma.accountRecoveryRequest.findUnique({ where: { id } });
    return r ? { id: r.id, userId: r.user_id, status: r.status, channel: r.channel, requestedAt: r.requested_at, availableAt: r.available_at, createdIp: r.created_ip } : null;
  }

  async listDeadLetters(kind: string | null, limit: number): Promise<DeadLetterView[]> {
    const rows = await this.prisma.outboxEvent.findMany({
      where: { status: 'dead_letter', ...(kind && { kind: kind as never }) },
      orderBy: { created_at: 'desc' },
      take: limit,
    });
    return rows.map((r) => {
      const p = (r.payload ?? {}) as Record<string, unknown>;
      const envelope = (p['envelope'] ?? {}) as Record<string, unknown>;
      const summary = r.kind === 'webhook'
        ? { subscriptionId: p['subscriptionId'] ?? null, type: envelope['type'] ?? null }
        : r.kind === 'backchannel_logout'
          ? { clientId: p['clientId'] ?? null, sid: p['sid'] ?? null }
          : { template: r.template };
      return { id: r.id, kind: r.kind, eventId: r.event_id, attempts: r.attempts, lastError: r.last_error, createdAt: r.created_at, summary };
    });
  }

  async requeueDeadLetter(id: string): Promise<boolean> {
    // A requeued webhook gets a fresh 24 h retry window (created_at reset).
    const result = await this.prisma.outboxEvent.updateMany({
      where: { id, status: 'dead_letter', kind: 'webhook' },
      data: { status: 'pending', available_at: new Date(), created_at: new Date(), last_error: null },
    });
    return result.count === 1;
  }
}
