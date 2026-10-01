/**
 * Load-test fixtures (§14.8). Creates, in the database the server under test
 * uses: N verified users with a known password (hashed with the server's
 * configured Argon2id parameters), one confidential client, one refresh
 * token family per user, and one SSO session per user. Writes
 * load/.seed.json (gitignored: it holds test secrets) for the k6 scripts.
 *
 *   LOAD_USERS=200 bun run load/seed.ts
 *
 * Never run against production: it refuses NODE_ENV=production.
 */
import { createHash, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { validateEnv } from '../src/infrastructure/config/env.js';
import { initRedis, disconnectRedis } from '../src/adapters/outbound/cache/redis-client.js';
import { createContainer } from '../src/infrastructure/container.js';
import { getPrismaClient, disconnectPrisma } from '../src/adapters/outbound/persistence/prisma-client.js';
import { Argon2PasswordHasher } from '../src/adapters/outbound/security/argon2.hashers.js';

const env = validateEnv();
if (env.NODE_ENV === 'production') throw new Error('Refusing to seed load-test data in production');

const count = Number(process.env['LOAD_USERS'] ?? 100);
const password = `load-test passphrase ${randomBytes(4).toString('hex')}`;
const redis = initRedis(env.REDIS_URL, env.REDIS_PASSWORD || undefined);
await new Promise<void>((resolve) => redis.once('ready', () => resolve()));
const container = await createContainer(env, redis);
await container.oidc.signingKeys.ensureActiveKey();
const prisma = getPrismaClient();

const { client, clientSecret } = await container.oidc.registration.register({
  name: `Load ${Date.now()}`, type: 'confidential_web', redirectUris: ['https://load.example.test/cb'],
});
// The server's own Argon2id parameters, so login cost under load is realistic.
const passwordHash = await new Argon2PasswordHasher({ memoryCost: env.ARGON2_MEMORY_COST, timeCost: env.ARGON2_TIME_COST, parallelism: env.ARGON2_PARALLELISM }).hash(password);
const legal = await container.legalService.current();

const users: { email: string; userId: string; refreshToken: string; sessionSecret: string }[] = [];
for (let i = 0; i < count; i++) {
  const userId = crypto.randomUUID();
  const email = `load-${i}-${randomBytes(3).toString('hex')}@load.example.test`;
  await prisma.user.create({ data: { id: userId, email, password_hash: passwordHash, first_name: 'Load', last_name: `User ${i}`, email_verified: true } });
  if (legal.length) await container.legalService.accept(userId, legal.map((d) => d.id), { ipAddress: '127.0.0.1', userAgent: 'load-seed' });
  const issued = await container.sessionService.issue({
    user: { id: userId, email, emailVerified: true }, sessionClass: 'standard', authEvents: [{ method: 'password' }], ipAddress: '127.0.0.1', userAgent: 'load-seed',
  });
  const grant = await container.oidc.grants.create({
    userId, clientInternalId: client.id, ssoSessionHandle: issued.session.handle, scopes: ['openid', 'offline_access'], resources: [],
    acr: 'urn:aethirax:acr:aal1', amr: ['pwd'], authTime: new Date(),
  });
  const refreshToken = randomBytes(32).toString('base64url');
  await prisma.oAuthRefreshToken.create({
    data: {
      grant_id: grant.id, family_id: crypto.randomUUID(), token_hash: createHash('sha256').update(refreshToken).digest('hex'),
      idle_expires_at: new Date(Date.now() + 86_400_000), absolute_expires_at: new Date(Date.now() + 7 * 86_400_000),
    },
  });
  users.push({ email, userId, refreshToken, sessionSecret: issued.secret });
}

writeFileSync(new URL('./.seed.json', import.meta.url), JSON.stringify({ password, clientId: client.clientId, clientSecret, users }, null, 2));
console.log(`[load-seed] ${count} users, client ${client.clientId} → load/.seed.json`);
await disconnectRedis();
await disconnectPrisma();
process.exit(0);
