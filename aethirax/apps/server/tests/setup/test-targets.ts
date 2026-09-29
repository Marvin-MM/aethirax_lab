/**
 * Resolves (and validates) the Postgres and Redis targets used by tests.
 * Shared by the test preload and scripts/prepare-test-db.ts.
 */
const TEST_DB_NAME = 'aethirax_test';
const TEST_REDIS_DB = 15;

type Env = Record<string, string | undefined>;

export function resolveTestDatabaseUrl(env: Env): string {
  const explicit = env['TEST_DATABASE_URL'];
  const base = explicit ?? env['DATABASE_URL'] ?? `postgresql://postgres:postgres@localhost:5432/${TEST_DB_NAME}`;
  const url = new URL(base);
  if (!explicit) url.pathname = `/${TEST_DB_NAME}`;
  // Prisma-only pool params are meaningless for the pg adapter.
  url.searchParams.delete('connection_limit');
  url.searchParams.delete('pool_timeout');
  const dbName = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!dbName.endsWith('_test')) {
    throw new Error(`[test-env] Refusing to run: test database "${dbName}" does not end with "_test".`);
  }
  return url.toString();
}

export function resolveTestRedisUrl(env: Env): string {
  const explicit = env['TEST_REDIS_URL'];
  const url = new URL(explicit ?? env['REDIS_URL'] ?? 'redis://localhost:6379');
  if (!explicit) url.pathname = `/${TEST_REDIS_DB}`;
  const dbIndex = Number(url.pathname.replace(/^\//, '') || '0');
  if (dbIndex !== TEST_REDIS_DB) {
    throw new Error(`[test-env] Refusing to run: test Redis must use logical database ${TEST_REDIS_DB}, got ${dbIndex}.`);
  }
  return url.toString();
}
