/**
 * Priority 8: rate limiting & lockout redesign.
 * - InMemoryRateLimiter enforces a stricter ceiling than the caller's
 *   intended max (divided by expected replica count).
 * - FailsafeRateLimiter routes to the in-memory fallback exactly when
 *   Redis looks unavailable, and never disables limiting outright.
 */
import { describe, test, expect } from 'bun:test';
import { InMemoryRateLimiter } from '../../../src/adapters/outbound/cache/in-memory-rate-limiter.js';
import { FailsafeRateLimiter } from '../../../src/adapters/outbound/cache/failsafe-rate-limiter.js';
import { createMockRateLimiter } from '../../helpers/mocks.js';

describe('InMemoryRateLimiter (Priority 8)', () => {
  test('enforces a stricter ceiling than the caller-intended max', async () => {
    const limiter = new InMemoryRateLimiter();
    const key = 'test-key';
    // Intended max=10, but the in-memory fallback divides by the expected
    // replica count, so it should start rejecting well before 10 calls.
    const results = [];
    for (let i = 0; i < 10; i++) {
      results.push(await limiter.check(key, 10, 60_000));
    }
    const allowedCount = results.filter((r) => r.allowed).length;
    expect(allowedCount).toBeLessThan(10);
  });

  test('never allows fewer than 1 request even for a very low max', async () => {
    const limiter = new InMemoryRateLimiter();
    const result = await limiter.check('k', 1, 60_000);
    expect(result.allowed).toBe(true);
  });

  test('reset clears the counter for a key', async () => {
    const limiter = new InMemoryRateLimiter();
    await limiter.check('k', 1, 60_000);
    await limiter.check('k', 1, 60_000); // now over the (divided) limit
    await limiter.reset('k');
    const result = await limiter.check('k', 1, 60_000);
    expect(result.allowed).toBe(true);
  });
});

describe('FailsafeRateLimiter (Priority 8: never fails open)', () => {
  test('routes to the primary (Redis) limiter when Redis is healthy', async () => {
    let primaryCalled = false;
    let fallbackCalled = false;
    const primary = createMockRateLimiter({ check: async () => { primaryCalled = true; return { allowed: true, remaining: 1, resetAt: new Date() }; } });
    const fallback = createMockRateLimiter({ check: async () => { fallbackCalled = true; return { allowed: true, remaining: 1, resetAt: new Date() }; } });
    const limiter = new FailsafeRateLimiter(primary, fallback, () => false);

    await limiter.check('k', 10, 60_000);
    expect(primaryCalled).toBe(true);
    expect(fallbackCalled).toBe(false);
  });

  test('routes to the in-memory fallback when Redis is unavailable — never disables limiting', async () => {
    let primaryCalled = false;
    let fallbackCalled = false;
    const primary = createMockRateLimiter({ check: async () => { primaryCalled = true; return { allowed: true, remaining: 1, resetAt: new Date() }; } });
    const fallback = createMockRateLimiter({ check: async () => { fallbackCalled = true; return { allowed: true, remaining: 1, resetAt: new Date() }; } });
    const limiter = new FailsafeRateLimiter(primary, fallback, () => true);

    await limiter.check('k', 10, 60_000);
    expect(primaryCalled).toBe(false);
    expect(fallbackCalled).toBe(true);
  });
});

describe('InMemoryRateLimiter memory bounds', () => {
  test('sweeps expired counters and fails closed for new keys once the table is full', async () => {
    const { InMemoryRateLimiter } = await import('../../../src/adapters/outbound/cache/in-memory-rate-limiter.js');
    const limiter = new InMemoryRateLimiter({ expectedReplicas: 1, maxKeys: 3 });
    for (const key of ['a', 'b', 'c']) expect((await limiter.check(key, 10, 60_000)).allowed).toBe(true);
    // Table full, nothing expired → a brand-new key is refused.
    expect((await limiter.check('d', 10, 60_000)).allowed).toBe(false);
    // Existing keys keep working.
    expect((await limiter.check('a', 10, 60_000)).allowed).toBe(true);

    const expiring = new InMemoryRateLimiter({ expectedReplicas: 1, maxKeys: 2 });
    await expiring.check('x', 10, 1);
    await expiring.check('y', 10, 1);
    await Bun.sleep(5);
    // Full table triggers a sweep; both counters expired → room for new keys.
    expect((await expiring.check('z', 10, 60_000)).allowed).toBe(true);
    expect(expiring.size).toBe(1);
  });
});
