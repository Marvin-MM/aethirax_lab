/**
 * Priority 1: Redis→JWT fallback removal — fail closed.
 * Verifies that when the underlying session store throws (simulating Redis
 * being unreachable), CircuitBreakerSessionStore surfaces
 * AuthSessionStoreUnavailableError instead of any stateless fallback.
 */
import { describe, test, expect } from 'bun:test';
import { CircuitBreakerSessionStore } from '../../../src/adapters/outbound/cache/circuit-breaker-session.store.js';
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

    const store = new CircuitBreakerSessionStore(failingInner, wrap);

    await expect(store.findById('some-session-id')).rejects.toBeInstanceOf(AuthSessionStoreUnavailableError);
  });

  test('a healthy inner store still resolves normally through the breaker', async () => {
    const healthyInner = createMockSessionStore();
    const wrap = createRedisCircuitBreaker({
      failureThreshold: 5,
      resetTimeoutMs: 30000,
      callTimeoutMs: 1000,
    });
    const store = new CircuitBreakerSessionStore(healthyInner, wrap);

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
    const store = new CircuitBreakerSessionStore(failingInner, wrap);

    for (let i = 0; i < 3; i++) {
      await expect(store.findById('x')).rejects.toBeInstanceOf(AuthSessionStoreUnavailableError);
    }
  });
});
