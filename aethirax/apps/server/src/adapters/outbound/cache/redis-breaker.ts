/**
 * Routes every Redis-backed adapter through ONE shared circuit breaker, so
 * failures anywhere accumulate on the same circuit. While it is open, calls
 * fail closed with AuthSessionStoreUnavailableError (HTTP 503) instead of
 * hanging on Redis timeouts or surfacing raw errors as 500s. There is no
 * fallback authentication path.
 */
import { withSpan } from '../../../infrastructure/observability/telemetry.js';
type RedisWrap = <T extends unknown[], R>(fn: (...args: T) => Promise<R>) => (...args: T) => Promise<R>;

/** Runs an operation through the circuit breaker. */
export type BreakerExec = <R>(op: () => Promise<R>) => Promise<R>;

/** Builds one executor over a single breaker. */
export function createBreakerExec(wrap: RedisWrap): BreakerExec {
  return wrap((op: () => Promise<unknown>) => op()) as BreakerExec;
}

/** Routes every method of `target` through the breaker executor. */
export function withBreaker<T extends object>(target: T, exec: BreakerExec): T {
  const adapter = target.constructor?.name ?? 'redis';
  return new Proxy(target, {
    get(obj, prop, receiver) {
      const value = Reflect.get(obj, prop, receiver) as unknown;
      if (typeof value !== 'function') return value;
      const operation = String(prop);
      // §14.7: one client span per adapter call (operation name only, never keys or values).
      return (...args: unknown[]) => withSpan(`redis ${adapter}.${operation}`, { 'db.system': 'redis', 'db.operation': operation, 'db.redis.adapter': adapter }, () =>
        exec(() => (value as (...a: unknown[]) => Promise<unknown>).apply(obj, args)));
    },
  });
}
