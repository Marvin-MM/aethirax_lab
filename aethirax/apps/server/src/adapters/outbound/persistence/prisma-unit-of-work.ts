/**
 * Prisma unit of work (§12.1).
 *
 * `run` opens one interactive transaction and keeps its client in
 * AsyncLocalStorage. Repositories are built on `withAmbientTransaction(prisma)`,
 * a proxy that resolves every call to the open transaction client when there
 * is one and to the shared client otherwise, so a use case only marks the
 * boundary and every repository write inside it commits atomically.
 *
 * Inside a unit of work, `$transaction` joins the open transaction (callback
 * form gets the same client; array form runs in order). Isolation options of
 * a joined call are ignored: the outer transaction decides. Outside one, a
 * callback-form `$transaction` opened through the proxy becomes a unit of
 * work itself, so repositories called from its callback join it too.
 *
 * Work deferred with `afterCommit` runs after a successful commit, in order,
 * with its own errors logged; it is dropped when the transaction rolls back.
 *
 * A transaction that fails with a serialization failure or a deadlock
 * (SQLSTATE 40001 / 40P01, expected under Serializable isolation) is retried
 * as a whole, a few times with jitter. Work inside a unit of work must
 * therefore be safe to run again: database writes roll back; anything else
 * (Redis counters, logs) may repeat.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import type { PrismaClientType } from './prisma-client.js';
import type { IUnitOfWork } from '../../../contexts/platform/ports/unit-of-work.port.js';
import { logger } from '../../../infrastructure/logger.js';

type TransactionClient = Parameters<Parameters<PrismaClientType['$transaction']>[0]>[0];

interface UnitOfWorkState {
  tx: TransactionClient;
  open: boolean;
  afterCommit: (() => Promise<unknown>)[];
}

const storage = new AsyncLocalStorage<UnitOfWorkState>();

/** Longest a unit of work may hold its connection. */
const TRANSACTION_TIMEOUT_MS = 15_000;
/** Longest to wait for a pooled connection before failing. */
const TRANSACTION_MAX_WAIT_MS = 5_000;

function openState(): UnitOfWorkState | undefined {
  const state = storage.getStore();
  return state?.open ? state : undefined;
}

type TransactionOptions = Parameters<PrismaClientType['$transaction']>[1];

const MAX_ATTEMPTS = 3;

/** Serialization failure or deadlock: the transaction may simply be run again. */
export function isRetryableTransactionError(err: unknown): boolean {
  const e = err as {
    code?: unknown;
    message?: unknown;
    cause?: { originalCode?: unknown; kind?: unknown };
    meta?: { code?: unknown; driverAdapterError?: { cause?: { originalCode?: unknown; kind?: unknown } } };
  } | null;
  const adapter = e?.meta?.driverAdapterError?.cause;
  const codes = [e?.code, e?.cause?.originalCode, e?.meta?.code, adapter?.originalCode];
  if (codes.includes('40001') || codes.includes('40P01') || codes.includes('P2034')) return true;
  if (e?.cause?.kind === 'TransactionWriteConflict' || adapter?.kind === 'TransactionWriteConflict') return true;
  // Raw queries (P2010) report the SQLSTATE in the message.
  return e?.code === 'P2010' && typeof e.message === 'string' && /Code: `(40001|40P01)`/.test(e.message);
}

/** Opens a transaction on the shared client and makes it the ambient one for `work`; retries serialization failures. */
async function runInNewTransaction<T>(prisma: PrismaClientType, work: (tx: TransactionClient) => Promise<T>, options?: TransactionOptions): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await runOnce(prisma, work, options);
    } catch (err) {
      if (attempt >= MAX_ATTEMPTS || !isRetryableTransactionError(err)) throw err;
      logger.warn({ attempt }, '[UnitOfWork] serialization conflict, retrying the transaction');
      await new Promise((r) => setTimeout(r, 10 * attempt + Math.floor(Math.random() * 25)));
    }
  }
}

async function runOnce<T>(prisma: PrismaClientType, work: (tx: TransactionClient) => Promise<T>, options?: TransactionOptions): Promise<T> {
  const afterCommit: (() => Promise<unknown>)[] = [];
  let state: UnitOfWorkState | undefined;
  try {
    const result = await prisma.$transaction(
      (tx) => {
        state = { tx, open: true, afterCommit };
        return storage.run(state, () => work(tx));
      },
      { timeout: TRANSACTION_TIMEOUT_MS, maxWait: TRANSACTION_MAX_WAIT_MS, ...options },
    );
    if (state) state.open = false;
    for (const task of afterCommit) {
      try {
        await task();
      } catch (err) {
        logger.error({ err }, '[UnitOfWork] after-commit task failed');
      }
    }
    return result;
  } finally {
    if (state) state.open = false;
  }
}

export class PrismaUnitOfWork implements IUnitOfWork {
  constructor(private readonly prisma: PrismaClientType) {}

  run<T>(work: () => Promise<T>): Promise<T> {
    if (openState()) return work();
    return runInNewTransaction(this.prisma, () => work());
  }

  async afterCommit(task: () => Promise<unknown>): Promise<void> {
    const state = openState();
    if (state) {
      state.afterCommit.push(task);
      return;
    }
    await task();
  }

  isActive(): boolean {
    return openState() !== undefined;
  }
}

function joinTransaction(tx: TransactionClient) {
  return (arg: unknown): Promise<unknown> => {
    if (typeof arg === 'function') return (arg as (client: TransactionClient) => Promise<unknown>)(tx);
    return (async () => {
      const results: unknown[] = [];
      for (const operation of arg as Promise<unknown>[]) results.push(await operation);
      return results;
    })();
  };
}

/**
 * The Prisma client repositories are built on: the open unit of work's
 * transaction client when there is one, the shared client otherwise.
 */
export function withAmbientTransaction(prisma: PrismaClientType): PrismaClientType {
  return new Proxy(prisma, {
    get(target, property) {
      const state = openState();
      if (!state) {
        if (property === '$transaction') {
          return (arg: unknown, options?: TransactionOptions): Promise<unknown> =>
            typeof arg === 'function'
              ? runInNewTransaction(target, arg as (tx: TransactionClient) => Promise<unknown>, options)
              : target.$transaction(arg as Parameters<PrismaClientType['$transaction']>[0] & unknown[], options as never);
        }
        const value: unknown = Reflect.get(target, property);
        return typeof value === 'function' ? value.bind(target) : value;
      }
      if (property === '$transaction') return joinTransaction(state.tx);
      const value: unknown = Reflect.get(state.tx, property);
      return typeof value === 'function' ? value.bind(state.tx) : value;
    },
  });
}
