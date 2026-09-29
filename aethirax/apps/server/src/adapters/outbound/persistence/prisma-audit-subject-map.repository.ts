/**
 * Prisma implementation of IAuditSubjectMapRepository.
 * This table is the only place a "who" for an audit row can be updated —
 * audit_logs rows are immutable (enforced by a DB trigger), so deletion or
 * deactivation pseudonymizes here instead of touching the audit trail.
 */
import type { IAuditSubjectMapRepository, AuditSubjectMapEntry } from '../../../ports/outbound/index.js';
import type { PrismaClientType } from './prisma-client.js';

export class PrismaAuditSubjectMapRepository implements IAuditSubjectMapRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async upsert(userId: string, displayIdentifier: string, ipAddress?: string): Promise<void> {
    // Never resurrect a pseudonymized subject: once erasure has run, writing the
    // identity back would silently undo it. `updateMany` with the guard in the
    // where-clause is a no-op for such rows; a plain upsert would overwrite them.
    const updated = await this.prisma.auditSubjectMap.updateMany({
      where: { user_id: userId, pseudonymized_at: null },
      data: {
        display_identifier: displayIdentifier,
        ...(ipAddress !== undefined && { ip_last_seen: ipAddress }),
      },
    });
    if (updated.count > 0) return;

    // No live row — either it never existed, or it is pseudonymized. Creating
    // races with a concurrent create, and a unique-constraint conflict means the
    // row already exists (and is therefore pseudonymized), so it is left alone.
    try {
      await this.prisma.auditSubjectMap.create({
        data: {
          user_id: userId,
          display_identifier: displayIdentifier,
          ...(ipAddress !== undefined && { ip_last_seen: ipAddress }),
        },
      });
    } catch {
      // Row exists and is pseudonymized (or was created concurrently): leave it.
    }
  }

  async pseudonymize(userId: string): Promise<void> {
    await this.prisma.auditSubjectMap.updateMany({
      where: { user_id: userId },
      data: {
        display_identifier: null,
        ip_last_seen: null,
        pseudonymized_at: new Date(),
      },
    });
  }

  async findByUserId(userId: string): Promise<AuditSubjectMapEntry | null> {
    const record = await this.prisma.auditSubjectMap.findUnique({ where: { user_id: userId } });
    if (!record) return null;
    return {
      userId: record.user_id,
      displayIdentifier: record.display_identifier,
      ipLastSeen: record.ip_last_seen,
      createdAt: record.created_at,
      pseudonymizedAt: record.pseudonymized_at,
    };
  }
}
