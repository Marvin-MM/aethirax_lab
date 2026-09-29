/**
 * Prisma implementation of IAuditLogRepository.
 */
import type {
  IAuditLogRepository, CreateAuditLogInput, ListAuditLogsParams, AuditLogListItem,
} from '../../../ports/outbound/index.js';
import { AuditLog } from '../../../domain/entities/index.js';
import type { PrismaClientType } from './prisma-client.js';
import type { AuditLog as PrismaAuditLog, Prisma, AuditActorType, AuditSeverity, AuditEventType } from '../../../generated/prisma/client.js';
import { AuditEventType as AuditEventTypeEnum } from '../../../generated/prisma/client.js';

export class PrismaAuditLogRepository implements IAuditLogRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: CreateAuditLogInput): Promise<AuditLog> {
    // Build data carefully to satisfy exactOptionalPropertyTypes + Prisma's JSON field
    const data: Prisma.AuditLogUncheckedCreateInput = {
      id: input.id,
      user_id: input.userId,
      event_type: input.eventType as Prisma.AuditLogUncheckedCreateInput['event_type'],
      ip_address: input.ipAddress,
      user_agent: input.userAgent,
      actor_type: (input.actorType ?? 'user') as AuditActorType,
      severity: (input.severity ?? 'info') as AuditSeverity,
    };

    if (input.metadata !== undefined) {
      data.metadata = input.metadata as Prisma.InputJsonValue;
    }
    if (input.serviceCallerIdentity !== undefined) {
      data.service_caller_identity = input.serviceCallerIdentity;
    }
    if (input.requestId !== undefined) {
      data.request_id = input.requestId;
    }

    const record = await this.prisma.auditLog.create({ data });
    return this.toDomain(record);
  }

  async findByUserId(userId: string, limit = 50): Promise<AuditLog[]> {
    const records = await this.prisma.auditLog.findMany({
      where: { user_id: userId },
      orderBy: { created_at: 'desc' },
      take: limit,
    });
    return records.map((r) => this.toDomain(r));
  }

  async listRecent(params: ListAuditLogsParams): Promise<{ items: AuditLogListItem[]; total: number }> {
    const where: Prisma.AuditLogWhereInput = {};
    if (params.severity) where.severity = params.severity as AuditSeverity;
    // Free-text from the query string; Prisma rejects a value outside the enum,
    // so an unknown event type is treated as "no such events" rather than a 500.
    if (params.eventType) {
      if (!(params.eventType in AuditEventTypeEnum)) return { items: [], total: 0 };
      where.event_type = params.eventType as AuditEventType;
    }
    if (params.userId) where.user_id = params.userId;

    const [records, total] = await Promise.all([
      this.prisma.auditLog.findMany({
        where,
        orderBy: { created_at: 'desc' },
        take: params.limit,
        skip: params.offset,
      }),
      this.prisma.auditLog.count({ where }),
    ]);

    // Resolve subjects so the console shows who an event is about rather than a
    // wall of UUIDs. audit_subject_map is authoritative and is consulted first:
    // a pseudonymized subject has a row there with a null identifier and MUST
    // stay unresolved. Only user ids with no map row at all — audit rows written
    // before the map existed — fall back to the live `users` record.
    const subjectIds = [...new Set(records.map((record) => record.user_id).filter((id): id is string => Boolean(id)))];
    const subjects = subjectIds.length
      ? await this.prisma.auditSubjectMap.findMany({
          where: { user_id: { in: subjectIds } },
          select: { user_id: true, display_identifier: true },
        })
      : [];
    const subjectById = new Map(subjects.map((subject) => [subject.user_id, subject.display_identifier]));

    const unmapped = subjectIds.filter((id) => !subjectById.has(id));
    if (unmapped.length > 0) {
      const users = await this.prisma.user.findMany({
        where: { id: { in: unmapped } },
        select: { id: true, email: true },
      });
      for (const user of users) subjectById.set(user.id, user.email);
    }

    return {
      items: records.map((record) => ({
        id: record.id,
        userId: record.user_id,
        eventType: record.event_type as string,
        ipAddress: record.ip_address,
        userAgent: record.user_agent,
        actorType: record.actor_type as string,
        severity: record.severity as string,
        subjectIdentifier: record.user_id ? (subjectById.get(record.user_id) ?? null) : null,
        serviceCallerIdentity: record.service_caller_identity,
        requestId: record.request_id,
        metadata: record.metadata as Record<string, unknown> | null,
        createdAt: record.created_at,
      })),
      total,
    };
  }

  private toDomain(record: PrismaAuditLog): AuditLog {
    return new AuditLog({
      id: record.id,
      userId: record.user_id,
      eventType: record.event_type as string,
      ipAddress: record.ip_address,
      userAgent: record.user_agent,
      metadata: record.metadata as Record<string, unknown> | null,
      createdAt: record.created_at,
    });
  }
}
