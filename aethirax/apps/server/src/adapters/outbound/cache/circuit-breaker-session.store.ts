/**
 * Decorator around ISessionStore that routes every Redis call through a
 * single shared circuit breaker. When the breaker is open, calls fail
 * closed with AuthSessionStoreUnavailableError instead of hanging on
 * Redis's own timeout or — worse — silently authenticating via a stateless
 * fallback. There is no fallback: session revocation lives entirely in
 * Redis, so an unreachable Redis means auth cannot proceed.
 *
 * One breaker wraps a generic thunk executor so failures across all
 * session-store operations (create/findById/refresh/revoke/...) accumulate
 * against the same circuit, rather than each method tripping independently.
 */
import type { ISessionStore } from '../../../ports/outbound/index.js';
import type { Session, SessionData } from '../../../domain/entities/session.js';

type RedisWrap = <T extends unknown[], R>(fn: (...args: T) => Promise<R>) => (...args: T) => Promise<R>;

/** Runs an operation through a circuit breaker. */
export type BreakerExec = <R>(op: () => Promise<R>) => Promise<R>;

/**
 * Builds ONE executor over a single breaker. Every Redis-backed adapter is
 * routed through the same executor so failures accumulate on one circuit.
 */
export function createBreakerExec(wrap: RedisWrap): BreakerExec {
  return wrap((op: () => Promise<unknown>) => op()) as BreakerExec;
}

/**
 * Routes every method of `target` through the breaker executor. While the
 * breaker is open, calls fail closed with AuthSessionStoreUnavailableError
 * (HTTP 503) instead of surfacing raw Redis errors as 500s.
 */
export function withBreaker<T extends object>(target: T, exec: BreakerExec): T {
  return new Proxy(target, {
    get(obj, prop, receiver) {
      const value = Reflect.get(obj, prop, receiver) as unknown;
      if (typeof value !== 'function') return value;
      return (...args: unknown[]) => exec(() => (value as (...a: unknown[]) => Promise<unknown>).apply(obj, args));
    },
  });
}

export class CircuitBreakerSessionStore implements ISessionStore {
  constructor(
    private readonly inner: ISessionStore,
    private readonly exec: BreakerExec,
  ) {}

  create(session: Session, ttlSeconds: number): Promise<void> {
    return this.exec(() => this.inner.create(session, ttlSeconds));
  }

  findById(sessionId: string): Promise<Session | null> {
    return this.exec(() => this.inner.findById(sessionId));
  }

  refresh(sessionId: string, newTtlSeconds: number): Promise<void> {
    return this.exec(() => this.inner.refresh(sessionId, newTtlSeconds));
  }

  revoke(sessionId: string, userId: string): Promise<void> {
    return this.exec(() => this.inner.revoke(sessionId, userId));
  }

  revokeAll(userId: string): Promise<number> {
    return this.exec(() => this.inner.revokeAll(userId));
  }

  listByUserId(userId: string): Promise<SessionData[]> {
    return this.exec(() => this.inner.listByUserId(userId));
  }

  addToUserSessionSet(userId: string, sessionId: string, ttlSeconds: number): Promise<void> {
    return this.exec(() => this.inner.addToUserSessionSet(userId, sessionId, ttlSeconds));
  }

  getUserSessionVersion(userId: string): Promise<number | null> {
    return this.exec(() => this.inner.getUserSessionVersion(userId));
  }

  seedUserSessionVersion(userId: string, version: number): Promise<void> {
    return this.exec(() => this.inner.seedUserSessionVersion(userId, version));
  }

  incrementUserSessionVersion(userId: string): Promise<number> {
    return this.exec(() => this.inner.incrementUserSessionVersion(userId));
  }

  rotate(oldSessionId: string | null, newSession: Session, ttlSeconds: number): Promise<void> {
    return this.exec(() => this.inner.rotate(oldSessionId, newSession, ttlSeconds));
  }

  recordStepUp(sessionId: string): Promise<void> {
    return this.exec(() => this.inner.recordStepUp(sessionId));
  }

  markEmailVerified(userId: string): Promise<void> {
    return this.exec(() => this.inner.markEmailVerified(userId));
  }
}
