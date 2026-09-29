/**
 * Fails when prisma/schema.prisma and the migration history disagree.
 *
 * Applies every migration to the (guarded) TEST database, then asks Prisma
 * for the diff between that database and the schema. Anything other than an
 * empty migration means a schema change was made without a migration (or a
 * hand-written migration does not match the schema).
 */
import { resolveTestDatabaseUrl } from '../tests/setup/test-targets.js';

const url = resolveTestDatabaseUrl(process.env);

const prepare = Bun.spawnSync(['bun', 'run', 'scripts/prepare-test-db.ts'], { stdout: 'inherit', stderr: 'inherit', env: process.env });
if (prepare.exitCode !== 0) process.exit(prepare.exitCode ?? 1);

const diff = Bun.spawnSync(
  ['bunx', '--bun', 'prisma', 'migrate', 'diff', '--from-config-datasource', '--to-schema', 'prisma/schema.prisma', '--script'],
  { env: { ...process.env, DATABASE_URL: url }, stdout: 'pipe', stderr: 'inherit' },
);
const sql = diff.stdout.toString().split('\n').filter((line) => !line.startsWith('Loaded Prisma')).join('\n').trim();
if (diff.exitCode !== 0) process.exit(diff.exitCode ?? 1);
if (sql && sql !== '-- This is an empty migration.') {
  console.error('[check-migration-drift] schema.prisma and migrations differ:\n');
  console.error(sql);
  process.exit(1);
}
console.log('[check-migration-drift] no drift.');
