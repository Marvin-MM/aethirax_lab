/**
 * Per-instance in-memory rate limiter (Priority 8) — the fallback used on
 * auth endpoints (login/signup/password-reset/OTP) when Redis looks
 * unavailable. Auth endpoints never fail open: if the Redis-backed limiter
 * can't be trusted, this takes over rather than disabling rate limiting.
 *
 * Caveat this exists to address: each replica has its own independent
 * counters here, so the same global `max` would be effectively
 * multiplied by the replica count. To compensate, the effective ceiling is
 * divided by the expected replica count — stricter than the caller's
 * intended limit, by design. Memory is bounded: expired counters are swept
 * periodically and the table has a hard key cap (new keys fail closed).
 * This is an emergency fallback, not a long-term substitute for Redis.
 */
import type { IRateLimiter, RateLimitResult } from '../../../ports/outbound/index.js';

const DEFAULT_EXPECTED_REPLICAS = 2;
const MIN_EFFECTIVE_MAX = 1;
/** Hard cap on tracked keys. Beyond it, NEW keys are denied (fail closed) rather than evicting live counters. */
const DEFAULT_MAX_KEYS = 100_000;
/** Expired counters are swept every N checks, bounding memory without a timer. */
const SWEEP_EVERY_CHECKS = 1_000;

interface Counter {
  count: number;
  resetAt: number;
}

export class InMemoryRateLimiter implements IRateLimiter {
  private readonly counters = new Map<string, Counter>();
  private checksSinceSweep = 0;

  constructor(
    private readonly options: { expectedReplicas?: number; maxKeys?: number } = {},
  ) {}

  /** Number of live counters (for tests and diagnostics). */
  get size(): number {
    return this.counters.size;
  }

  async check(key: string, max: number, windowMs: number): Promise<RateLimitResult> {
    const replicas = this.options.expectedReplicas ?? DEFAULT_EXPECTED_REPLICAS;
    const effectiveMax = Math.max(MIN_EFFECTIVE_MAX, Math.floor(max / replicas));
    const now = Date.now();
    this.maybeSweep(now);
    const existing = this.counters.get(key);

    if (!existing && this.counters.size >= (this.options.maxKeys ?? DEFAULT_MAX_KEYS)) {
      // Table full even after sweeping: refuse rather than evict (evicting
      // would let a key-flooding attacker reset other clients' counters).
      return { allowed: false, remaining: 0, resetAt: new Date(now + windowMs) };
    }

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

  private maybeSweep(now: number): void {
    this.checksSinceSweep += 1;
    const full = this.counters.size >= (this.options.maxKeys ?? DEFAULT_MAX_KEYS);
    if (this.checksSinceSweep < SWEEP_EVERY_CHECKS && !full) return;
    this.checksSinceSweep = 0;
    for (const [key, counter] of this.counters) {
      if (counter.resetAt <= now) this.counters.delete(key);
    }
  }
}
