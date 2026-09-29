/**
 * Circuit breaker implementations using opossum.
 * Wraps Redis and PostgreSQL operations for resilience.
 *
 * Redis circuit breaker: on open, every wrapped call fails closed with
 * AuthSessionStoreUnavailableError. There is no fallback authentication
 * path — session revocation is the entire reason sessions live in Redis,
 * and any stateless fallback would silently defeat it.
 * DB circuit breaker: on open, returns 503 errors.
 */
import CircuitBreaker from 'opossum';
import { logger } from '../logger.js';
import { ServiceUnavailableError, AuthSessionStoreUnavailableError } from '../../shared/errors/index.js';

export interface CircuitBreakerConfig {
  failureThreshold: number;
  resetTimeoutMs: number;
  callTimeoutMs: number;
}

type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

// Global state tracking for health endpoint
const circuitBreakerStates: Record<string, CircuitState> = {};
let redisUnavailable = false;

/** True when the Redis circuit breaker is open — session validation fails closed. */
export function isRedisUnavailable(): boolean {
  return redisUnavailable;
}

export function getCircuitBreakerStates(): Record<string, string> {
  return { ...circuitBreakerStates };
}

/**
 * Creates a circuit breaker wrapping any async function.
 */
export function createCircuitBreaker<T extends unknown[], R>(
  name: string,
  fn: (...args: T) => Promise<R>,
  config: CircuitBreakerConfig,
  onOpen?: () => void,
  onClose?: () => void,
): CircuitBreaker<T, R> {
  const breaker = new CircuitBreaker(fn, {
    name,
    timeout: config.callTimeoutMs,
    errorThresholdPercentage: (config.failureThreshold / (config.failureThreshold + 5)) * 100,
    volumeThreshold: config.failureThreshold,
    resetTimeout: config.resetTimeoutMs,
  });

  circuitBreakerStates[name] = 'CLOSED';

  breaker.on('open', () => {
    circuitBreakerStates[name] = 'OPEN';
    logger.error(
      { circuitBreaker: name },
      `[CircuitBreaker] ${name} OPENED — dependency unavailable`,
    );
    onOpen?.();
  });

  breaker.on('halfOpen', () => {
    circuitBreakerStates[name] = 'HALF_OPEN';
    logger.warn(
      { circuitBreaker: name },
      `[CircuitBreaker] ${name} HALF-OPEN — testing recovery`,
    );
  });

  breaker.on('close', () => {
    circuitBreakerStates[name] = 'CLOSED';
    logger.info(
      { circuitBreaker: name },
      `[CircuitBreaker] ${name} CLOSED — dependency recovered`,
    );
    onClose?.();
  });

  breaker.on('fallback', (result) => {
    logger.warn(
      { circuitBreaker: name, fallbackResult: result },
      `[CircuitBreaker] ${name} fallback triggered`,
    );
  });

  breaker.on('failure', (err) => {
    logger.error(
      { circuitBreaker: name, err },
      `[CircuitBreaker] ${name} recorded failure`,
    );
  });

  return breaker;
}

/**
 * Creates the Redis circuit breaker.
 * On open: every call through this wrapper fails closed with
 * AuthSessionStoreUnavailableError instead of waiting out Redis's own timeout.
 * On close: Redis has recovered, calls pass through normally again.
 */
export function createRedisCircuitBreaker(
  config: CircuitBreakerConfig,
): <T extends unknown[], R>(fn: (...args: T) => Promise<R>) => (...args: T) => Promise<R> {
  return function wrap<T extends unknown[], R>(fn: (...args: T) => Promise<R>) {
    const breaker = createCircuitBreaker(
      'redis',
      fn,
      config,
      () => {
        redisUnavailable = true;
        logger.error('[Redis CB] OPEN — session store unavailable, failing closed');
      },
      () => {
        redisUnavailable = false;
        logger.info('[Redis CB] CLOSED — Redis recovered');
      },
    );

    breaker.fallback((): never => {
      throw new AuthSessionStoreUnavailableError();
    });

    return (...args: T): Promise<R> => {
      return breaker.fire(...args);
    };
  };
}

/**
 * Creates the PostgreSQL circuit breaker.
 * On open: all DB operations return ServiceUnavailableError.
 */
export function createDbCircuitBreaker(
  config: CircuitBreakerConfig,
): <T extends unknown[], R>(fn: (...args: T) => Promise<R>) => (...args: T) => Promise<R> {
  return function wrap<T extends unknown[], R>(fn: (...args: T) => Promise<R>) {
    const breaker = createCircuitBreaker('postgresql', fn, config);

    breaker.fallback((): never => {
      throw new ServiceUnavailableError('Database is temporarily unavailable. Please try again shortly.');
    });

    return (...args: T): Promise<R> => {
      return breaker.fire(...args);
    };
  };
}
