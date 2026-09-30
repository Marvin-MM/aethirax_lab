/**
 * `idempotency_keys` (§14.3). The first request inserts the row (primary key
 * on scope + key makes the claim atomic); its response is stored when it
 * completes. A row stuck in flight for longer than the lock timeout (crashed
 * request) can be taken over.
 */
import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { IdempotencyBegin, IIdempotencyStore } from '../../ports/idempotency.port.js';

const TTL_MS = 24 * 60 * 60 * 1000;
const IN_FLIGHT_TIMEOUT_MS = 60 * 1000;

export class PrismaIdempotencyStore implements IIdempotencyStore {
  constructor(private readonly prisma: PrismaClientType) {}

  async begin(scope: string, key: string, requestHash: string): Promise<IdempotencyBegin> {
    const now = new Date();
    const inserted = await this.prisma.$executeRaw`
      INSERT INTO idempotency_keys (scope, key, request_hash, created_at, expires_at)
      VALUES (${scope}, ${key}, ${requestHash}, ${now}, ${new Date(now.getTime() + TTL_MS)})
      ON CONFLICT (scope, key) DO NOTHING`;
    if (inserted === 1) return { state: 'new' };

    const row = await this.prisma.idempotencyKey.findUnique({ where: { scope_key: { scope, key } } });
    if (!row) return this.begin(scope, key, requestHash); // deleted concurrently
    if (row.expires_at <= now) {
      await this.prisma.idempotencyKey.deleteMany({ where: { scope, key, expires_at: { lte: now } } });
      return this.begin(scope, key, requestHash);
    }
    if (row.request_hash !== requestHash) return { state: 'conflict' };
    if (row.response_snapshot !== null) return { state: 'replay', response: row.response_snapshot };
    // In flight. Take over a request that has been stuck for too long.
    const stale = new Date(now.getTime() - IN_FLIGHT_TIMEOUT_MS);
    const taken = await this.prisma.idempotencyKey.updateMany({
      where: { scope, key, response_snapshot: { equals: null as never }, created_at: { lt: stale } },
      data: { created_at: now },
    });
    return taken.count === 1 ? { state: 'new' } : { state: 'in_progress' };
  }

  async complete(scope: string, key: string, requestHash: string, response: unknown): Promise<void> {
    await this.prisma.idempotencyKey.updateMany({
      where: { scope, key, request_hash: requestHash },
      data: { response_snapshot: (response ?? {}) as never },
    });
  }

  async abandon(scope: string, key: string): Promise<void> {
    await this.prisma.idempotencyKey.deleteMany({ where: { scope, key } });
  }

  async purgeExpired(now: Date = new Date()): Promise<number> {
    return (await this.prisma.idempotencyKey.deleteMany({ where: { expires_at: { lte: now } } })).count;
  }
}
