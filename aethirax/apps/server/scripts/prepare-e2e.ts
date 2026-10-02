/**
 * Prepares the end-to-end test stack (Phase 13): resets the E2E database and
 * Redis database, applies every migration, publishes test legal documents,
 * and registers the mock client. Writes the mock client's credentials to
 * `E2E_STATE_FILE` (gitignored; test-only secrets).
 *
 * Safety: refuses any database whose name does not end in `_e2e`, any Redis
 * database other than 14, and NODE_ENV=production.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { Client } from 'pg';
import Redis from 'ioredis';

const databaseUrl = process.env['DATABASE_URL'] ?? '';
const redisUrl = process.env['REDIS_URL'] ?? '';
const stateFile = process.env['E2E_STATE_FILE'] ?? '';
const mockOrigin = process.env['MOCK_CLIENT_ORIGIN'] ?? 'http://localhost:4100';

if (process.env['NODE_ENV'] === 'production') throw new Error('[prepare-e2e] refusing to run in production');
const dbName = new URL(databaseUrl).pathname.slice(1);
if (!dbName.endsWith('_e2e')) throw new Error(`[prepare-e2e] refusing database "${dbName}" (must end in _e2e)`);
if (new URL(redisUrl).pathname !== '/14') throw new Error('[prepare-e2e] refusing Redis: E2E uses logical database 14');
if (!stateFile) throw new Error('[prepare-e2e] E2E_STATE_FILE is required');

// 1. Fresh database (created on first run).
const admin = new URL(databaseUrl);
admin.pathname = '/postgres';
const adminClient = new Client({ connectionString: admin.toString() });
await adminClient.connect();
try {
  const exists = await adminClient.query('SELECT 1 FROM pg_database WHERE datname = $1', [dbName]);
  if (exists.rowCount === 0) await adminClient.query(`CREATE DATABASE "${dbName.replace(/"/g, '')}"`);
} finally {
  await adminClient.end();
}
const client = new Client({ connectionString: databaseUrl });
await client.connect();
try {
  await client.query('DROP SCHEMA IF EXISTS public CASCADE');
  await client.query('CREATE SCHEMA public');
} finally {
  await client.end();
}
const migrate = Bun.spawnSync(['bunx', '--bun', 'prisma', 'migrate', 'deploy'], { env: process.env, stdout: 'ignore', stderr: 'inherit' });
if (migrate.exitCode !== 0) throw new Error('[prepare-e2e] migrate deploy failed');

const redis = new Redis(redisUrl, { maxRetriesPerRequest: 1, lazyConnect: true });
await redis.connect();
await redis.flushdb();
await redis.quit();

// 2. Fixtures through the application services (same rules as production).
const { validateEnv } = await import('../src/infrastructure/config/env.js');
const { initRedis, disconnectRedis } = await import('../src/adapters/outbound/cache/redis-client.js');
const { createContainer } = await import('../src/infrastructure/container.js');
const { disconnectPrisma } = await import('../src/adapters/outbound/persistence/prisma-client.js');
const env = validateEnv();
const appRedis = initRedis(env.REDIS_URL);
const container = await createContainer(env, appRedis);
await container.rbacService.seedAndReconcile();
await container.oidc.signingKeys.ensureActiveKey();

const actor = { userId: '00000000-0000-0000-0000-000000000000', ipAddress: '127.0.0.1', userAgent: 'prepare-e2e' };
for (const type of ['terms_of_service', 'privacy_policy'] as const) {
  await container.legalService.publish({
    type,
    version: '2026-10-01',
    isMaterialChange: true,
    contentUrl: `https://legal.example.test/${type}/2026-10-01`,
    contentSha256: createHash('sha256').update(`${type}:2026-10-01`).digest('hex'),
    publishedAt: new Date(Date.now() - 60_000),
  }, actor);
}

const { client: mock, clientSecret } = await container.oidc.registration.register({
  clientId: 'aethirax-e2e-mock',
  name: 'E2E Mock Client',
  type: 'confidential_web',
  redirectUris: [`${mockOrigin}/callback`],
  postLogoutRedirectUris: [`${mockOrigin}/logged-out`],
  returnUrls: [`${mockOrigin}/`],
  backchannelLogoutUri: `${mockOrigin}/backchannel-logout`,
  allowedScopes: ['openid', 'profile', 'email', 'offline_access', 'account:profile.read', 'account:sessions.read', 'account:sessions.revoke', 'account:apps.read'],
  allowedResources: env.ACCOUNT_API_RESOURCE ? [env.ACCOUNT_API_RESOURCE] : [],
  allowInsecureLocalhost: true,
  branding: { display_name: 'Mock Shop', primary_color: '#0f766e' },
});

// OpenID conformance run (docs/conformance): static clients for the suite's
// callback, listed in OIDC_CONFORMANCE_CLIENT_IDS, and a test user. Client 1
// takes RS256 ID tokens (mandatory to implement), client 2 the ES256 default;
// the third authenticates with client_secret_post.
const conformanceRedirect = process.env['CONFORMANCE_REDIRECT_URI'];
const conformance: { clients: { clientId: string; clientSecret: string }[]; user: { email: string; password: string } } | null = conformanceRedirect
  ? { clients: [], user: { email: 'conformance@op.aethirax.test', password: process.env['CONFORMANCE_USER_PASSWORD'] ?? 'conformance test passphrase 2026' } }
  : null;
if (conformance && conformanceRedirect) {
  const fixtures = [
    { clientId: 'aethirax-conformance-1', idTokenSignedResponseAlg: 'RS256' },
    { clientId: 'aethirax-conformance-2', idTokenSignedResponseAlg: 'ES256' },
    { clientId: 'aethirax-conformance-post', idTokenSignedResponseAlg: 'ES256' },
  ] as const;
  for (const { clientId, idTokenSignedResponseAlg } of fixtures) {
    const { client: registered, clientSecret: secret } = await container.oidc.registration.register({
      clientId,
      name: `OpenID conformance (${clientId})`,
      type: 'confidential_web',
      redirectUris: [conformanceRedirect, `${conformanceRedirect}?dummy1=lorem&dummy2=ipsum`],
      allowedScopes: ['openid', 'profile', 'email', 'offline_access'],
      idTokenSignedResponseAlg,
    });
    conformance.clients.push({ clientId: registered.clientId, clientSecret: secret! });
  }
  const { Argon2PasswordHasher } = await import('../src/adapters/outbound/security/argon2.hashers.js');
  const hasher = new Argon2PasswordHasher({ memoryCost: env.ARGON2_MEMORY_COST, timeCost: env.ARGON2_TIME_COST, parallelism: env.ARGON2_PARALLELISM });
  const userId = crypto.randomUUID();
  await container.userRepo.create({ id: userId, email: conformance.user.email, passwordHash: await hasher.hash(conformance.user.password), firstName: 'Conformance', lastName: 'Tester', emailVerified: true });
  const docs = await container.legalService.current();
  await container.legalService.accept(userId, docs.map((d) => d.id), { ipAddress: '127.0.0.1', userAgent: 'prepare-e2e' });
}

mkdirSync(dirname(stateFile), { recursive: true });
writeFileSync(stateFile, JSON.stringify({ clientId: mock.clientId, clientSecret, issuer: env.PUBLIC_ORIGIN, accountApi: env.ACCOUNT_API_RESOURCE, conformance }, null, 2), { mode: 0o600 });

await disconnectRedis();
await disconnectPrisma();
console.log(`[prepare-e2e] ${dbName} migrated; legal documents published; client ${mock.clientId} registered`);
process.exit(0);
