/**
 * Runs a mutating operation under an Idempotency-Key (§14.3). Without a key
 * the operation simply runs (the header is honoured, not required, on the
 * legacy/public endpoints). The scope must include the caller so two callers
 * can never collide on the same key.
 */
import { createHash } from 'node:crypto';
import { IDEMPOTENCY_KEY_PATTERN, type IIdempotencyStore } from '../ports/idempotency.port.js';
import { AuthError } from '../../../shared/errors/index.js';

export interface StoredResponse {
  status: number;
  body: unknown;
}

export function requestHash(parts: unknown): string {
  return createHash('sha256').update(JSON.stringify(parts ?? null)).digest('hex');
}

export async function idempotent(
  store: IIdempotencyStore,
  input: { scope: string; key: string | null | undefined; hash: string },
  run: () => Promise<StoredResponse>,
): Promise<StoredResponse> {
  if (!input.key) return run();
  if (!IDEMPOTENCY_KEY_PATTERN.test(input.key)) {
    throw new AuthError('Idempotency-Key must be 8-128 characters of letters, digits, "-", "_", ":" or ".".', 'VALIDATION_ERROR', 400);
  }
  const begun = await store.begin(input.scope, input.key, input.hash);
  if (begun.state === 'replay') return begun.response as StoredResponse;
  if (begun.state === 'conflict') throw new AuthError('This Idempotency-Key was already used with a different request.', 'IDEMPOTENCY_KEY_REUSED', 409);
  if (begun.state === 'in_progress') throw new AuthError('A request with this Idempotency-Key is still in progress.', 'IDEMPOTENCY_KEY_IN_PROGRESS', 409);
  try {
    const response = await run();
    await store.complete(input.scope, input.key, input.hash, response);
    return response;
  } catch (err) {
    // Failures are not cached: the client may retry with the same key.
    await store.abandon(input.scope, input.key);
    throw err;
  }
}
