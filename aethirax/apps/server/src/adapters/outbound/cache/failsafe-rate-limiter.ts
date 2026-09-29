/**
 * Wraps the Redis rate limiter with an in-memory fallback (Priority 8) for
 * auth endpoints specifically. When the Redis circuit breaker is open,
 * checks route to the stricter in-memory limiter instead of attempting
 * (and likely hanging or throwing on) a Redis call. Auth endpoints never
 * fail open — there is always an active limiter, just a stricter one
 * during a Redis outage.
 */
import type { IRateLimiter, RateLimitResult } from '../../../ports/outbound/index.js';

export class FailsafeRateLimiter implements IRateLimiter {
  constructor(
    private readonly primary: IRateLimiter,
    private readonly fallback: IRateLimiter,
    private readonly isRedisUnavailable: () => boolean,
  ) {}

  async check(key: string, max: number, windowMs: number): Promise<RateLimitResult> {
    const limiter = this.isRedisUnavailable() ? this.fallback : this.primary;
    return limiter.check(key, max, windowMs);
  }

  async reset(key: string): Promise<void> {
    // Reset both — whichever was active when the count accrued.
    await Promise.all([this.primary.reset(key), this.fallback.reset(key)]);
  }
}
