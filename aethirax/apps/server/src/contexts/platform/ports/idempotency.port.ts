/**
 * Idempotency for mutating calls (`Idempotency-Key` / gRPC `idempotency-key`
 * metadata): the same key and request returns the original result; the same
 * key with a different request is a conflict.
 */
export type IdempotencyBegin =
  | { state: 'new' }
  | { state: 'replay'; response: unknown }
  | { state: 'conflict' }
  | { state: 'in_progress' };

export interface IIdempotencyStore {
  begin(scope: string, key: string, requestHash: string): Promise<IdempotencyBegin>;
  complete(scope: string, key: string, requestHash: string, response: unknown): Promise<void>;
  /** Releases an in-flight key after a failure so the caller may retry. */
  abandon(scope: string, key: string): Promise<void>;
  /** Retention: removes expired records. */
  purgeExpired(now?: Date): Promise<number>;
}

export const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9_\-:.]{8,128}$/;
