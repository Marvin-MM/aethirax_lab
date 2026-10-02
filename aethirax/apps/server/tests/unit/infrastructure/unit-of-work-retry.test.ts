import { describe, expect, test } from 'bun:test';
import { isRetryableTransactionError } from '../../../src/adapters/outbound/persistence/prisma-unit-of-work.js';

describe('unit of work retries', () => {
  test('serialization failures and deadlocks are retryable; other errors are not', () => {
    expect(isRetryableTransactionError({ name: 'DriverAdapterError', cause: { originalCode: '40001', kind: 'TransactionWriteConflict' } })).toBe(true);
    expect(isRetryableTransactionError({ cause: { originalCode: '40P01' } })).toBe(true);
    expect(isRetryableTransactionError({ code: 'P2034' })).toBe(true);
    expect(isRetryableTransactionError({ code: 'P2010', message: 'Raw query failed. Code: `40001`. Message: `could not serialize access`', meta: {} })).toBe(true);
    expect(isRetryableTransactionError({ code: 'P2010', meta: { driverAdapterError: { cause: { originalCode: '40001' } } } })).toBe(true);
    expect(isRetryableTransactionError({ code: 'P2010', message: 'Raw query failed. Code: `23505`.' })).toBe(false);
    expect(isRetryableTransactionError({ code: '23505' })).toBe(false);
    expect(isRetryableTransactionError(new Error('boom'))).toBe(false);
    expect(isRetryableTransactionError(null)).toBe(false);
  });
});
