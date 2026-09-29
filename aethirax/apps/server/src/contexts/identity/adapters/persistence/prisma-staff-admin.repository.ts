import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { IStaffAdminRepository } from '../../application/staff-admin-bootstrap.js';

export class PrismaStaffAdminRepository implements IStaffAdminRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async promote(emails: readonly string[], userIds: readonly string[]): Promise<string[]> {
    const candidates = await this.prisma.user.findMany({
      where: {
        is_staff_admin: false,
        OR: [
          ...(emails.length > 0 ? [{ email: { in: [...emails] } }] : []),
          ...(userIds.length > 0 ? [{ id: { in: [...userIds] } }] : []),
        ],
      },
      select: { id: true },
    });
    if (candidates.length === 0) return [];
    const ids = candidates.map((c) => c.id);
    await this.prisma.user.updateMany({ where: { id: { in: ids } }, data: { is_staff_admin: true } });
    return ids;
  }
}
