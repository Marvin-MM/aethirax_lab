/**
 * Prepares the integration-test targets: drops and recreates the `public`
 * schema of the TEST database, applies every migration, and flushes the TEST
 * Redis logical database.
 *
 * Safety: targets are resolved by tests/setup/test-targets.ts, which refuses
 * any database whose name does not end in `_test` and any Redis database
 * other than index 15.
 */
import { rmSync } from 'node:fs';
import { Client } from 'pg';
import Redis from 'ioredis';
import { resolveTestDatabaseUrl, resolveTestRedisUrl } from '../tests/setup/test-targets.js';

// Fresh log capture and secret registry for this run (§16 log scan).
rmSync(new URL('../test-artifacts/', import.meta.url).pathname, { recursive: true, force: true });

const url = resolveTestDatabaseUrl(process.env);
const dbName = new URL(url).pathname.slice(1);

const client = new Client({ connectionString: url });
await client.connect();
try {
  await client.query('DROP SCHEMA IF EXISTS public CASCADE');
  await client.query('CREATE SCHEMA public');
} finally {
  await client.end();
}

const proc = Bun.spawnSync(['bunx', '--bun', 'prisma', 'migrate', 'deploy'], {
  env: { ...process.env, DATABASE_URL: url },
  stdout: 'inherit',
  stderr: 'inherit',
});
if (proc.exitCode !== 0) {
  console.error(`[prepare-test-db] migrate deploy failed for ${dbName}`);
  process.exit(proc.exitCode ?? 1);
}
const redisUrl = resolveTestRedisUrl(process.env);
const redis = new Redis(redisUrl, { maxRetriesPerRequest: 1, lazyConnect: true });
await redis.connect();
await redis.flushdb();
await redis.quit();

console.log(`[prepare-test-db] ${dbName} reset and migrated; test Redis db flushed.`);
