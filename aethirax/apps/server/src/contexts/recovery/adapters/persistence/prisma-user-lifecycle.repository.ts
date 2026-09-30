import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { IUserLifecycleRepository } from '../../ports/recovery.ports.js';

export class PrismaUserLifecycleRepository implements IUserLifecycleRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async findDueForHardDelete(now: Date, limit: number): Promise<string[]> {
    const rows = await this.prisma.user.findMany({
      where: { status: 'deletion_scheduled', hard_delete_after: { lte: now } },
      select: { id: true },
      take: limit,
    });
    return rows.map((r) => r.id);
  }

  async hardDelete(userId: string, now: Date): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      // Re-check under the row lock: a restore may have won the race.
      const rows = await tx.$queryRaw<{ id: string }[]>`
        SELECT id FROM users WHERE id = ${userId}::uuid AND status = 'deletion_scheduled' AND hard_delete_after <= ${now} FOR UPDATE`;
      if (rows.length === 0) return false;
      // Every dependent row cascades from users (credentials, identities,
      // grants → refresh tokens, recovery, pending changes, known devices,
      // security codes). Audit, terms and security reports are FK-free.
      await tx.user.delete({ where: { id: userId } });
      return true;
    });
  }
}
