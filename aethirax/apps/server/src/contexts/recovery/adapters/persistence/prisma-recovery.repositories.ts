import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { RecoveryChannel, RecoveryRequest, RecoveryStatus } from '../../domain/recovery-request.js';
import type {
  EmailChangeRecord,
  IEmailChangeHistoryRepository,
  IRecoveryRequestRepository,
  ISecurityCodeRepository,
  ISecurityReportRepository,
  SecurityCodePurpose,
  StoredSecurityCode,
} from '../../ports/recovery.ports.js';

export class PrismaSecurityCodeRepository implements ISecurityCodeRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: { userId: string; purpose: SecurityCodePurpose; refId: string | null; codeHash: string; kid: string; expiresAt: Date }): Promise<void> {
    await this.prisma.securityCode.create({
      data: { user_id: input.userId, purpose: input.purpose, ref_id: input.refId, code_hash: input.codeHash, kid: input.kid, expires_at: input.expiresAt },
    });
  }

  async findUsable(userId: string, purpose: SecurityCodePurpose, now: Date): Promise<StoredSecurityCode[]> {
    const rows = await this.prisma.securityCode.findMany({
      where: { user_id: userId, purpose, used_at: null, expires_at: { gt: now } },
      orderBy: { created_at: 'desc' },
      take: 200,
    });
    return rows.map((r) => ({ id: r.id, userId: r.user_id, purpose: r.purpose, refId: r.ref_id, codeHash: r.code_hash, kid: r.kid }));
  }

  async markUsed(id: string, at: Date): Promise<boolean> {
    const result = await this.prisma.securityCode.updateMany({ where: { id, used_at: null }, data: { used_at: at } });
    return result.count === 1;
  }

  async invalidateAll(userId: string, purpose: SecurityCodePurpose, refId: string | null, at: Date): Promise<void> {
    await this.prisma.securityCode.updateMany({ where: { user_id: userId, purpose, used_at: null, ...(refId && { ref_id: refId }) }, data: { used_at: at } });
  }

  async purgeExpired(before: Date): Promise<number> {
    const result = await this.prisma.securityCode.deleteMany({ where: { OR: [{ expires_at: { lt: before } }, { used_at: { lt: before } }] } });
    return result.count;
  }
}

export class PrismaSecurityReportRepository implements ISecurityReportRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: { userId: string; notificationType: string | null; ipAddress: string; userAgent: string }): Promise<string> {
    const row = await this.prisma.securityReport.create({
      data: { user_id: input.userId, notification_type: input.notificationType, created_ip: input.ipAddress.slice(0, 64), created_user_agent: input.userAgent.slice(0, 512) },
    });
    return row.id;
  }
}

type RecoveryRow = Awaited<ReturnType<PrismaClientType['accountRecoveryRequest']['create']>>;

function toRecovery(row: RecoveryRow): RecoveryRequest {
  return {
    id: row.id,
    userId: row.user_id,
    status: row.status,
    channel: row.channel,
    requestedAt: row.requested_at,
    availableAt: row.available_at,
    completedAt: row.completed_at,
    cancelledAt: row.cancelled_at,
    cancelReason: row.cancel_reason,
    halfwayNotifiedAt: row.halfway_notified_at,
    finalNotifiedAt: row.final_notified_at,
  };
}

export class PrismaRecoveryRequestRepository implements IRecoveryRequestRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: { userId: string; channel: RecoveryChannel; availableAt: Date; ipAddress: string; userAgent: string }): Promise<RecoveryRequest> {
    const row = await this.prisma.accountRecoveryRequest.create({
      data: {
        user_id: input.userId,
        channel: input.channel,
        available_at: input.availableAt,
        created_ip: input.ipAddress.slice(0, 64),
        created_user_agent: input.userAgent.slice(0, 512),
      },
    });
    return toRecovery(row);
  }

  async findActiveForUser(userId: string): Promise<RecoveryRequest | null> {
    const row = await this.prisma.accountRecoveryRequest.findFirst({
      where: { user_id: userId, status: { in: ['pending_wait', 'ready'] } },
      orderBy: { requested_at: 'desc' },
    });
    return row ? toRecovery(row) : null;
  }

  async findById(id: string): Promise<RecoveryRequest | null> {
    const row = await this.prisma.accountRecoveryRequest.findUnique({ where: { id } });
    return row ? toRecovery(row) : null;
  }

  async listActive(limit: number): Promise<RecoveryRequest[]> {
    const rows = await this.prisma.accountRecoveryRequest.findMany({
      where: { status: { in: ['pending_wait', 'ready'] } },
      orderBy: { available_at: 'asc' },
      take: limit,
    });
    return rows.map(toRecovery);
  }

  async transition(id: string, from: RecoveryStatus[], to: RecoveryStatus, fields: { cancelReason?: string; at?: Date } = {}): Promise<boolean> {
    const at = fields.at ?? new Date();
    const result = await this.prisma.accountRecoveryRequest.updateMany({
      where: { id, status: { in: from } },
      data: {
        status: to,
        ...(to === 'completed' && { completed_at: at }),
        ...((to === 'cancelled' || to === 'expired') && { cancelled_at: at, cancel_reason: fields.cancelReason ?? to }),
      },
    });
    return result.count === 1;
  }

  async markNotified(id: string, which: 'halfway' | 'final', at: Date): Promise<boolean> {
    const result = which === 'halfway'
      ? await this.prisma.accountRecoveryRequest.updateMany({ where: { id, halfway_notified_at: null }, data: { halfway_notified_at: at } })
      : await this.prisma.accountRecoveryRequest.updateMany({ where: { id, final_notified_at: null }, data: { final_notified_at: at } });
    return result.count === 1;
  }
}

type HistoryRow = Awaited<ReturnType<PrismaClientType['emailChangeHistory']['create']>>;

function toHistory(row: HistoryRow): EmailChangeRecord {
  return {
    id: row.id,
    userId: row.user_id,
    oldEmail: row.old_email,
    newEmail: row.new_email,
    revertCodeHash: row.revert_code_hash,
    revertCodeKid: row.revert_code_kid,
    revertExpiresAt: row.revert_expires_at,
    revertedAt: row.reverted_at,
  };
}

export class PrismaEmailChangeHistoryRepository implements IEmailChangeHistoryRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: Omit<EmailChangeRecord, 'id' | 'revertedAt'>): Promise<EmailChangeRecord> {
    const row = await this.prisma.emailChangeHistory.create({
      data: {
        user_id: input.userId,
        old_email: input.oldEmail,
        new_email: input.newEmail,
        revert_code_hash: input.revertCodeHash,
        revert_code_kid: input.revertCodeKid,
        revert_expires_at: input.revertExpiresAt,
      },
    });
    return toHistory(row);
  }

  async findOpenByOldEmail(oldEmail: string, now: Date): Promise<EmailChangeRecord[]> {
    const rows = await this.prisma.emailChangeHistory.findMany({
      where: { old_email: oldEmail, reverted_at: null, revert_expires_at: { gt: now } },
      orderBy: { changed_at: 'desc' },
      take: 10,
    });
    return rows.map(toHistory);
  }

  async markReverted(id: string, at: Date): Promise<boolean> {
    const result = await this.prisma.emailChangeHistory.updateMany({ where: { id, reverted_at: null }, data: { reverted_at: at } });
    return result.count === 1;
  }

  /** Retention: history rows are kept only while their revert window is open. */
  async purgeClosed(before: Date): Promise<number> {
    const result = await this.prisma.emailChangeHistory.deleteMany({ where: { revert_expires_at: { lt: before } } });
    return result.count;
  }
}
