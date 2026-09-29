import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { EnqueueOutboxEvent, IOutboxEventRepository } from '../../ports/outbox.port.js';

type Db = Pick<PrismaClientType, 'outboxEvent'>;

export class PrismaOutboxEventRepository implements IOutboxEventRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async enqueue(event: EnqueueOutboxEvent, tx?: unknown): Promise<void> {
    const db = (tx as Db | undefined) ?? this.prisma;
    try {
      await db.outboxEvent.create({
        data: {
          kind: event.kind,
          payload: event.payload as never,
          ...(event.eventId && { event_id: event.eventId }),
          ...(event.idempotencyKey && { idempotency_key: event.idempotencyKey.slice(0, 100) }),
          ...(event.availableAt && { available_at: event.availableAt }),
        },
      });
    } catch (err) {
      // Unique violation on idempotency_key: already enqueued.
      if ((err as { code?: string }).code === 'P2002') return;
      throw err;
    }
  }
}
