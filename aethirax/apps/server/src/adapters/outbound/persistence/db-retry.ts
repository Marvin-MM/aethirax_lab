import { logger } from '../../../infrastructure/logger.js';

const TRANSIENT_ERROR_CODES = new Set([
  'ETIMEDOUT',
  'ECONNRESET',
  'ECONNREFUSED',
  'EPIPE',
  'EHOSTUNREACH',
  'P1001',
  'P1002',
  'P1008',
  'P1017',
]);

const TRANSIENT_MESSAGE_PATTERN =
  /connection terminated|connection closed|connection reset|server has closed the connection|timeout exceeded/i;

function isTransientDbError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as NodeJS.ErrnoException & { code?: string }).code;
  if (code && TRANSIENT_ERROR_CODES.has(code)) return true;
  return TRANSIENT_MESSAGE_PATTERN.test(err.message);
}

interface RetryOptions {
  retries?: number;
  baseDelayMs?: number;
  label?: string;
}

/**
 * Retries a database operation on transient connection errors (e.g. a pooled
 * connection dropped while idle, or the database waking from auto-suspend)
 * using exponential backoff. Non-transient errors are rethrown immediately.
 */
export async function withDbRetry<T>(fn: () => Promise<T>, opts: RetryOptions = {}): Promise<T> {
  const { retries = 3, baseDelayMs = 500, label = 'db-operation' } = opts;

  for (let attempt = 0; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      if (attempt >= retries || !isTransientDbError(err)) throw err;
      const delayMs = baseDelayMs * 2 ** attempt;
      logger.warn({ err, attempt: attempt + 1, retries, delayMs, label }, '[DB] Transient error, retrying');
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
}
