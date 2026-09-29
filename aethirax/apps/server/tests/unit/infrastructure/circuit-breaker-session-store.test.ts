/**
 * Priority 1: Redis→JWT fallback removal — fail closed.
 * Verifies that when the underlying session store throws (simulating Redis
 * being unreachable), CircuitBreakerSessionStore surfaces
 * AuthSessionStoreUnavailableError instead of any stateless fallback.
 */
import { describe, test, expect } from 'bun:test';
import { CircuitBreakerSessionStore, createBreakerExec, withBreaker } from '../../../src/adapters/outbound/cache/circuit-breaker-session.store.js';
import { createRedisCircuitBreaker } from '../../../src/infrastructure/circuit-breaker/index.js';
import { AuthSessionStoreUnavailableError } from '../../../src/shared/errors/index.js';
import { createMockSessionStore } from '../../helpers/mocks.js';

describe('CircuitBreakerSessionStore (Priority 1: fail closed, no JWT fallback)', () => {
  test('findById fails closed with AuthSessionStoreUnavailableError when Redis is unreachable', async () => {
    const failingInner = createMockSessionStore({
      findById: async () => {
        throw new Error('ECONNREFUSED: redis unreachable');
      },
    });

    const wrap = createRedisCircuitBreaker({
      failureThreshold: 1,
      resetTimeoutMs: 30000,
      callTimeoutMs: 1000,
    });

    const store = new CircuitBreakerSessionStore(failingInner, createBreakerExec(wrap));

    await expect(store.findById('some-session-id')).rejects.toBeInstanceOf(AuthSessionStoreUnavailableError);
  });

  test('a healthy inner store still resolves normally through the breaker', async () => {
    const healthyInner = createMockSessionStore();
    const wrap = createRedisCircuitBreaker({
      failureThreshold: 5,
      resetTimeoutMs: 30000,
      callTimeoutMs: 1000,
    });
    const store = new CircuitBreakerSessionStore(healthyInner, createBreakerExec(wrap));

    const result = await store.findById('nonexistent');
    expect(result).toBeNull();
  });

  test('repeated failures keep failing closed (never falls back to a stateless path)', async () => {
    const failingInner = createMockSessionStore({
      findById: async () => {
        throw new Error('ECONNREFUSED');
      },
    });
    const wrap = createRedisCircuitBreaker({
      failureThreshold: 1,
      resetTimeoutMs: 30000,
      callTimeoutMs: 1000,
    });
    const store = new CircuitBreakerSessionStore(failingInner, createBreakerExec(wrap));

    for (let i = 0; i < 3; i++) {
      await expect(store.findById('x')).rejects.toBeInstanceOf(AuthSessionStoreUnavailableError);
    }
  });

  test('withBreaker routes any Redis-backed adapter through the breaker and fails closed', async () => {
    const wrap = createRedisCircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 30000, callTimeoutMs: 1000 });
    const flaky = {
      calls: 0,
      async get(): Promise<string> {
        this.calls += 1;
        throw new Error('ECONNRESET');
      },
    };
    const guarded = withBreaker(flaky, createBreakerExec(wrap));
    await expect(guarded.get()).rejects.toBeInstanceOf(AuthSessionStoreUnavailableError);
    // Breaker is now open: the inner adapter is no longer called at all.
    await expect(guarded.get()).rejects.toBeInstanceOf(AuthSessionStoreUnavailableError);
    expect(flaky.calls).toBe(1);
  });
});
