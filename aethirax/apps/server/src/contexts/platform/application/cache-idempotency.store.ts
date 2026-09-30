/** Redis-backed idempotency records (24 h), via the shared cache store. */
import type { ICacheStore } from '../../../ports/outbound/index.js';
import type { IdempotencyBegin, IIdempotencyStore } from '../ports/idempotency.port.js';

const TTL_SECONDS = 24 * 60 * 60;
const LOCK_SECONDS = 60;

export class CacheIdempotencyStore implements IIdempotencyStore {
  constructor(private readonly cache: ICacheStore) {}

  async begin(scope: string, key: string, requestHash: string): Promise<IdempotencyBegin> {
    const stored = await this.cache.get(`idem:${scope}:${key}`);
    if (stored) {
      const record = JSON.parse(stored) as { hash: string; response: unknown };
      return record.hash === requestHash ? { state: 'replay', response: record.response } : { state: 'conflict' };
    }
    const holders = await this.cache.incr(`idem_lock:${scope}:${key}`, LOCK_SECONDS);
    return holders === 1 ? { state: 'new' } : { state: 'in_progress' };
  }

  async complete(scope: string, key: string, requestHash: string, response: unknown): Promise<void> {
    await this.cache.set(`idem:${scope}:${key}`, JSON.stringify({ hash: requestHash, response }), TTL_SECONDS);
    await this.cache.del(`idem_lock:${scope}:${key}`);
  }

  async abandon(scope: string, key: string): Promise<void> {
    await this.cache.del(`idem_lock:${scope}:${key}`);
  }
}
