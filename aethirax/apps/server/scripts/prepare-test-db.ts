/**
 * Prepares the integration-test database: drops and recreates the `public`
 * schema of the TEST database only, then applies every migration.
 *
 * Safety: the target is resolved by tests/setup/test-targets.ts, which
 * refuses any database whose name does not end in `_test`.
 */
import { Client } from 'pg';
import { resolveTestDatabaseUrl } from '../tests/setup/test-targets.js';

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
console.log(`[prepare-test-db] ${dbName} reset and migrated.`);
