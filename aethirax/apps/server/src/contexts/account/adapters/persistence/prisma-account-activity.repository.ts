import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { ActivityEntry, IAccountActivityRepository } from '../../ports/account.ports.js';

export class PrismaAccountActivityRepository implements IAccountActivityRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async listForUser(userId: string, eventTypes: readonly string[], limit: number, before: { createdAt: Date; id: string } | null): Promise<ActivityEntry[]> {
    const rows = await this.prisma.auditLog.findMany({
      where: {
        user_id: userId,
        event_type: { in: [...eventTypes] },
        ...(before && {
          OR: [
            { created_at: { lt: before.createdAt } },
            { created_at: before.createdAt, id: { lt: before.id } },
          ],
        }),
      },
      orderBy: [{ created_at: 'desc' }, { id: 'desc' }],
      take: limit,
      select: { id: true, event_type: true, ip_address: true, user_agent: true, metadata: true, created_at: true },
    });
    return rows.map((r) => {
      const metadata = (r.metadata ?? {}) as Record<string, unknown>;
      return {
        id: r.id,
        eventType: r.event_type,
        ipAddress: r.ip_address ?? '',
        userAgent: r.user_agent ?? '',
        clientId: typeof metadata['clientId'] === 'string' ? metadata['clientId'] : null,
        createdAt: r.created_at,
      };
    });
  }
}
