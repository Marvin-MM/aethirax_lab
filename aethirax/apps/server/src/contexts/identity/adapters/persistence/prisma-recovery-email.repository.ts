import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { IRecoveryEmailRepository, RecoveryEmailRecord } from '../../ports/recovery-email.port.js';

type Db = Pick<PrismaClientType, 'userRecoveryEmail'>;

export class PrismaRecoveryEmailRepository implements IRecoveryEmailRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async findByUserId(userId: string): Promise<RecoveryEmailRecord | null> {
    const row = await this.prisma.userRecoveryEmail.findUnique({ where: { user_id: userId } });
    if (!row) return null;
    return {
      userId: row.user_id,
      email: row.email,
      verifiedAt: row.verified_at,
      pendingEmail: row.pending_email,
      pendingRequestedAt: row.pending_requested_at,
    };
  }

  async setPending(userId: string, email: string, at: Date): Promise<void> {
    await this.prisma.userRecoveryEmail.upsert({
      where: { user_id: userId },
      create: { user_id: userId, pending_email: email.toLowerCase(), pending_requested_at: at },
      update: { pending_email: email.toLowerCase(), pending_requested_at: at },
    });
  }

  async promotePending(userId: string, at: Date, tx?: unknown): Promise<string | null> {
    const db = (tx as Db | undefined) ?? this.prisma;
    const row = await db.userRecoveryEmail.findUnique({ where: { user_id: userId } });
    if (!row?.pending_email) return null;
    await db.userRecoveryEmail.update({
      where: { user_id: userId },
      data: { email: row.pending_email, verified_at: at, pending_email: null, pending_requested_at: null },
    });
    return row.pending_email;
  }

  async remove(userId: string): Promise<void> {
    await this.prisma.userRecoveryEmail.deleteMany({ where: { user_id: userId } });
  }

  async findUserIdsByActiveEmail(email: string): Promise<string[]> {
    const rows = await this.prisma.userRecoveryEmail.findMany({ where: { email: { equals: email, mode: 'insensitive' } }, select: { user_id: true }, take: 10 });
    return rows.map((r) => r.user_id);
  }
}
