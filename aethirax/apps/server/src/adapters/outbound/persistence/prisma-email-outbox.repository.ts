/**
 * Prisma implementation of IEmailOutboxRepository (Priority 13).
 * Uses raw SQL for the claim step — Prisma's query builder has no
 * FOR UPDATE SKIP LOCKED support, and that's the whole point: it's what
 * lets multiple worker instances claim disjoint batches concurrently
 * without ever double-sending the same row.
 */
import type {
  IEmailOutboxRepository,
  EnqueueEmailInput,
  EmailOutboxRecord,
  EmailOutboxStatus,
} from '../../../ports/outbound/index.js';
import type { PrismaClientType } from './prisma-client.js';

export class PrismaEmailOutboxRepository implements IEmailOutboxRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async enqueue(input: EnqueueEmailInput): Promise<void> {
    await this.prisma.outboxEvent.create({
      data: {
        id: crypto.randomUUID(),
        to_address: input.toAddress,
        template: input.template,
        payload: input.payload as never,
        ...(input.idempotencyKey !== undefined && { idempotency_key: input.idempotencyKey }),
      },
    }).catch((err: unknown) => {
      // Unique violation on idempotency_key — duplicate enqueue, treat as success.
      const code = (err as { code?: string })?.code;
      if (code !== 'P2002') throw err;
    });
  }

  async claimBatch(limit: number): Promise<EmailOutboxRecord[]> {
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.$queryRaw<
        Array<{
          id: string;
          to_address: string;
          template: string;
          payload: unknown;
          status: EmailOutboxStatus;
          attempts: number;
          idempotency_key: string | null;
          last_error: string | null;
          available_at: Date;
          created_at: Date;
          sent_at: Date | null;
          locked_at: Date | null;
          lease_id: string | null;
          provider_message_id: string | null;
        }>
      >`
        SELECT id, to_address, template, payload, status, attempts, idempotency_key, last_error, available_at, created_at, sent_at, locked_at, lease_id, provider_message_id
        FROM outbox_events
        WHERE kind = 'email'
          AND ((status = 'pending' AND available_at <= NOW())
            OR (status = 'processing' AND locked_at < NOW() - INTERVAL '10 minutes'))
        ORDER BY available_at ASC
        LIMIT ${limit}
        FOR UPDATE SKIP LOCKED
      `;

      if (rows.length === 0) return [];

      // One lease per claim: a worker that loses its lease (row reclaimed
      // after the 10-minute stale window) can no longer overwrite the
      // outcome written by the new owner.
      const leaseId = crypto.randomUUID();
      const lockedAt = new Date();
      await tx.outboxEvent.updateMany({
        where: { id: { in: rows.map((r) => r.id) } },
        data: { status: 'processing', locked_at: lockedAt, lease_id: leaseId },
      });

      return rows.map((r) => this.toDomain({ ...r, status: 'processing', locked_at: lockedAt, lease_id: leaseId }));
    });
  }

  async markSent(id: string, leaseId: string, redactedPayload: Record<string, unknown>, providerMessageId: string): Promise<boolean> {
    const { count } = await this.prisma.outboxEvent.updateMany({
      where: { id, lease_id: leaseId, status: 'processing' },
      data: { status: 'sent', sent_at: new Date(), locked_at: null, lease_id: null, provider_message_id: providerMessageId, payload: redactedPayload as never },
    });
    return count === 1;
  }

  async markFailedExpired(id: string, leaseId: string, error: string, redactedPayload: Record<string, unknown>): Promise<boolean> {
    const { count } = await this.prisma.outboxEvent.updateMany({
      where: { id, lease_id: leaseId, status: 'processing' },
      data: {
        status: 'failed',
        last_error: error.slice(0, 2000),
        payload: redactedPayload as never,
        locked_at: null,
        lease_id: null,
      },
    });
    return count === 1;
  }

  async markFailedOrRetry(
    id: string,
    leaseId: string,
    error: string,
    nextAvailableAt: Date | null,
    redactedPayload?: Record<string, unknown>,
  ): Promise<boolean> {
    const { count } = await this.prisma.outboxEvent.updateMany({
      where: { id, lease_id: leaseId, status: 'processing' },
      data: {
        attempts: { increment: 1 },
        last_error: error.slice(0, 2000),
        status: nextAvailableAt ? 'pending' : 'failed',
        locked_at: null,
        lease_id: null,
        ...(nextAvailableAt && { available_at: nextAvailableAt }),
        ...(!nextAvailableAt && redactedPayload && { payload: redactedPayload as never }),
      },
    });
    return count === 1;
  }

  async getDeliveryStats(): Promise<{ pendingSecurityEmails: number; failedSecurityEmails: number; stuckSecurityEmails: number }> {
    const securityTemplates = ['verification_otp', 'password_reset_otp'];
    const [pendingSecurityEmails, failedSecurityEmails, stuckSecurityEmails] = await Promise.all([
      this.prisma.outboxEvent.count({
        where: { template: { in: securityTemplates }, status: { in: ['pending', 'processing'] as never } },
      }),
      this.prisma.outboxEvent.count({
        where: { template: { in: securityTemplates }, status: 'failed' as never },
      }),
      this.prisma.outboxEvent.count({
        where: { template: { in: securityTemplates }, status: 'processing' as never, locked_at: { lt: new Date(Date.now() - 10 * 60 * 1000) } },
      }),
    ]);
    return { pendingSecurityEmails, failedSecurityEmails, stuckSecurityEmails };
  }

  private toDomain(record: {
    id: string;
    to_address: string;
    template: string;
    payload: unknown;
    status: EmailOutboxStatus;
    attempts: number;
    idempotency_key: string | null;
    last_error: string | null;
    available_at: Date;
    created_at: Date;
    sent_at: Date | null;
    locked_at: Date | null;
    lease_id: string | null;
    provider_message_id: string | null;
  }): EmailOutboxRecord {
    return {
      id: record.id,
      toAddress: record.to_address,
      template: record.template,
      payload: record.payload as Record<string, unknown>,
      status: record.status,
      attempts: record.attempts,
      idempotencyKey: record.idempotency_key,
      lastError: record.last_error,
      availableAt: record.available_at,
      createdAt: record.created_at,
      sentAt: record.sent_at,
      lockedAt: record.locked_at,
      leaseId: record.lease_id,
      providerMessageId: record.provider_message_id,
    };
  }
}
