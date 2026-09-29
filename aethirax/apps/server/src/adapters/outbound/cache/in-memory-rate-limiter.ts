/**
 * Per-instance in-memory rate limiter (Priority 8) — the fallback used on
 * auth endpoints (login/signup/password-reset/OTP) when Redis looks
 * unavailable. Auth endpoints never fail open: if the Redis-backed limiter
 * can't be trusted, this takes over rather than disabling rate limiting.
 *
 * Caveat this exists to address: each replica has its own independent
 * counters here, so the same global `max` would be effectively
 * multiplied by the replica count. To compensate, the effective ceiling is
 * divided by EXPECTED_REPLICAS (matching this service's k8s
 * maxReplicas) — stricter than the caller's intended limit, by design.
 * This is an emergency fallback, not a long-term substitute for Redis.
 */
import type { IRateLimiter, RateLimitResult } from '../../../ports/outbound/index.js';

const EXPECTED_REPLICAS = 2;
const MIN_EFFECTIVE_MAX = 1;

interface Counter {
  count: number;
  resetAt: number;
}

export class InMemoryRateLimiter implements IRateLimiter {
  private readonly counters = new Map<string, Counter>();

  async check(key: string, max: number, windowMs: number): Promise<RateLimitResult> {
    const effectiveMax = Math.max(MIN_EFFECTIVE_MAX, Math.floor(max / EXPECTED_REPLICAS));
    const now = Date.now();
    const existing = this.counters.get(key);

    if (!existing || existing.resetAt <= now) {
      const resetAt = now + windowMs;
      this.counters.set(key, { count: 1, resetAt });
      return { allowed: 1 <= effectiveMax, remaining: Math.max(0, effectiveMax - 1), resetAt: new Date(resetAt) };
    }

    existing.count += 1;
    return {
      allowed: existing.count <= effectiveMax,
      remaining: Math.max(0, effectiveMax - existing.count),
      resetAt: new Date(existing.resetAt),
    };
  }

  async reset(key: string): Promise<void> {
    this.counters.delete(key);
  }
}
