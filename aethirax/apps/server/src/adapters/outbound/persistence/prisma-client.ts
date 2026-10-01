/**
 * Prisma client singleton for Prisma 7 + @prisma/adapter-pg.
 *
 * In Prisma 7, PrismaClient is instantiated with the pg Pool directly
 * through the adapter — no changes to the adapter API vs v6, but the
 * schema no longer carries the URL (that now lives in prisma.config.ts).
 *
 * Connection pooling is handled by one process-wide pg.Pool. Its budget is
 * intentionally small by default; deployment capacity must account for the
 * configured maximum multiplied by the number of replicas.
 */
import { randomUUID } from 'node:crypto';
import { PrismaClient } from '../../../generated/prisma/client.js';
import { PrismaPg } from '@prisma/adapter-pg';
import { Pool, type PoolConfig } from 'pg';
import { logger } from '../../../infrastructure/logger.js';
import { SpanKind, SpanStatusCode } from '@opentelemetry/api';
import { safeAttributes, tracer } from '../../../infrastructure/observability/telemetry.js';

export type PrismaClientType = ReturnType<typeof createPrismaClient>;

interface AuthDatabaseState {
  prisma: PrismaClientType | null;
  pool: Pool | null;
}

const globalDatabaseState = globalThis as typeof globalThis & {
  __aethiraxDatabaseState?: AuthDatabaseState;
};
const databaseState = globalDatabaseState.__aethiraxDatabaseState ?? {
  prisma: null,
  pool: null,
};
globalDatabaseState.__aethiraxDatabaseState = databaseState;

const DEFAULT_POOL_MAX = 3;
const DEFAULT_POOL_IDLE_TIMEOUT_MS = 60_000;
const DEFAULT_POOL_CONNECTION_TIMEOUT_MS = 5_000;
const DEFAULT_POOL_MAX_LIFETIME_SECONDS = 1_800;

type DatabasePoolEnvironment = Readonly<Record<string, string | undefined>>;

function positiveInteger(value: string | null | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

export function buildDatabasePoolConfig(
  databaseUrl: string,
  environment: DatabasePoolEnvironment = process.env,
): PoolConfig {
  const url = new URL(databaseUrl);
  url.searchParams.delete('connection_limit');
  url.searchParams.delete('pool_timeout');

  const config: PoolConfig = {
    connectionString: url.toString(),
    max: positiveInteger(environment.DB_POOL_MAX, DEFAULT_POOL_MAX),
    idleTimeoutMillis: positiveInteger(environment.DB_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_IDLE_TIMEOUT_MS),
    connectionTimeoutMillis: positiveInteger(environment.DB_POOL_CONNECTION_TIMEOUT_MS, DEFAULT_POOL_CONNECTION_TIMEOUT_MS),
    maxLifetimeSeconds: positiveInteger(environment.DB_POOL_MAX_LIFETIME_SECONDS, DEFAULT_POOL_MAX_LIFETIME_SECONDS),
    keepAlive: true,
    // Pin every session to UTC. Prisma's driver-adapter path serialises JS
    // Dates as a *naive UTC wall-clock* string with no offset, so the server
    // applies its own TimeZone when storing them. On a host in Africa/Kampala
    // that wrote every app-supplied timestamp three hours early. App-to-app
    // round trips shift back by the same amount and look correct, so the skew
    // only surfaces where a stored value meets server time — which is exactly
    // where the email outbox lives: `available_at <= NOW()` made a backed-off
    // send immediately due, and `locked_at < NOW() - INTERVAL '10 minutes'`
    // made every in-flight claim look stale at once, so a verification or
    // password-reset mail could be picked up and sent twice.
    options: '-c timezone=UTC',
  };
  if (url.searchParams.get('sslmode') === 'require') config.ssl = { rejectUnauthorized: false };
  return config;
}

/**
 * §14.7: a client span per SQL statement. Only the operation keyword is
 * recorded (SELECT / INSERT / …): never the statement text or parameters.
 */
function instrumentPgQueries(target: { query: (...args: never[]) => unknown }): void {
  const original = target.query.bind(target) as (...args: unknown[]) => unknown;
  target.query = ((...args: unknown[]) => {
    const text = typeof args[0] === 'string' ? args[0] : (args[0] as { text?: string } | undefined)?.text ?? '';
    const operation = /^\s*(\w+)/.exec(text)?.[1]?.toUpperCase() ?? 'QUERY';
    const span = tracer().startSpan(`pg ${operation}`, { kind: SpanKind.CLIENT, attributes: safeAttributes({ 'db.system': 'postgresql', 'db.operation': operation }) });
    const result = original(...args);
    if (result && typeof (result as Promise<unknown>).then === 'function') {
      (result as Promise<unknown>).then(
        () => span.end(),
        () => { span.setStatus({ code: SpanStatusCode.ERROR }); span.end(); },
      );
    } else {
      span.end();
    }
    return result;
  }) as typeof target.query;
}

function createPrismaClient(): PrismaClient {
  const databaseUrl = process.env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_URL environment variable is not set');
  }

  const parsedDatabaseUrl = new URL(databaseUrl);
  const ignoredLegacyPoolParameters = ['connection_limit', 'pool_timeout']
    .filter((parameter) => parsedDatabaseUrl.searchParams.has(parameter));
  if (ignoredLegacyPoolParameters.length > 0) {
    logger.warn(
      { ignoredParameters: ignoredLegacyPoolParameters },
      '[Prisma/pg] Ignoring legacy URL pool parameters; configure DB_POOL_* environment variables',
    );
  }

  const poolConfig = buildDatabasePoolConfig(databaseUrl);
  const pool = new Pool(poolConfig);
  databaseState.pool = pool;
  const poolId = randomUUID();
  let connectionsOpened = 0;

  pool.on('error', (err) => {
    logger.error({ err }, '[Prisma/pg] Unexpected pool error');
  });

  pool.on('connect', (client) => {
    instrumentPgQueries(client);
    connectionsOpened += 1;
    logger.debug(
      {
        poolId,
        connectionNumber: connectionsOpened,
        total: pool.totalCount,
        idle: pool.idleCount,
        waiting: pool.waitingCount,
        max: pool.options.max,
      },
      '[Prisma/pg] Physical database connection opened',
    );
  });

  pool.on('remove', () => {
    logger.debug(
      { poolId, total: pool.totalCount, idle: pool.idleCount, waiting: pool.waitingCount },
      '[Prisma/pg] Physical database connection closed',
    );
  });

  const adapter = new PrismaPg(pool);

  const client = new PrismaClient({
    adapter,
    log: [
      { emit: 'event', level: 'warn' },
      { emit: 'event', level: 'error' },
    ],
  });

  client.$on('warn', (e: { message: string; timestamp: Date }) => {
    logger.warn({ message: e.message }, '[Prisma] Warning');
  });

  client.$on('error', (e: { message: string; timestamp: Date }) => {
    logger.error({ message: e.message }, '[Prisma] Error');
  });

  return client;
}

export function getPrismaClient(): PrismaClientType {
  if (!databaseState.prisma) {
    databaseState.prisma = createPrismaClient();
    logger.info(
      {
        poolMax: databaseState.pool?.options.max,
        idleTimeoutMs: databaseState.pool?.options.idleTimeoutMillis,
        maxLifetimeSeconds: databaseState.pool?.options.maxLifetimeSeconds,
      },
      '[Prisma] Client initialized with one process-wide pool',
    );
  }
  return databaseState.prisma;
}

export function getDatabasePoolStats(): { total: number; idle: number; waiting: number; max: number } | null {
  if (!databaseState.pool) return null;
  return {
    total: databaseState.pool.totalCount,
    idle: databaseState.pool.idleCount,
    waiting: databaseState.pool.waitingCount,
    max: databaseState.pool.options.max,
  };
}

export async function disconnectPrisma(): Promise<void> {
  if (databaseState.prisma) {
    await databaseState.prisma.$disconnect();
    databaseState.prisma = null;
  }
  if (databaseState.pool) {
    await databaseState.pool.end();
    databaseState.pool = null;
  }
  logger.info('[Prisma] Disconnected');
}
