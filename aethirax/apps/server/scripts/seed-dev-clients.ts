/**
 * Seeds the development OAuth clients (idempotent):
 *
 *   aethirax-mock-web     confidential web client (client_secret_basic)
 *   aethirax-mock-native  native public client (PKCE, loopback redirect)
 *
 *   bun run db:seed:clients
 *
 * Refuses to run in production. The web client's secret is printed ONCE to
 * this terminal (it is stored only as a keyed hash). Re-seeding an existing
 * client reconciles its URIs, scopes and resources with this file (so a
 * changed PUBLIC_ORIGIN or mock origin takes effect) but never prints or
 * rotates a secret.
 */
import { validateEnv } from '../src/infrastructure/config/env.js';
import { getPrismaClient, disconnectPrisma } from '../src/adapters/outbound/persistence/prisma-client.js';
import { PrismaClientRepository } from '../src/contexts/oidc/adapters/persistence/prisma-oidc.repositories.js';
import { ClientRegistrationService, type RegisterClientInput } from '../src/contexts/oidc/application/client-registration.service.js';
import { resolveKeyRing } from '../src/shared/crypto/key-ring.js';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const env = validateEnv();
if (env.NODE_ENV === 'production') {
  console.error('[seed-dev-clients] refusing to seed development clients in production');
  process.exit(1);
}

const mockOrigin = process.env['MOCK_CLIENT_ORIGIN'] ?? 'http://localhost:4000';
/** Where the server reaches the mock client (differs inside a container network). */
const mockBackchannel = process.env['MOCK_CLIENT_BACKCHANNEL_URL'] ?? `${mockOrigin}/backchannel-logout`;
/** Optional: the mock web client's credentials for apps/mock-client (local stacks only). */
const stateFile = process.env['MOCK_CLIENT_STATE_FILE'];
const clients = new PrismaClientRepository(getPrismaClient());
const registration = new ClientRegistrationService(
  clients,
  resolveKeyRing({ ringJson: env.CLIENT_SECRET_HMAC_KEY_RING, currentSecret: env.CLIENT_SECRET_HMAC_KEY }),
);

const seeds: RegisterClientInput[] = [
  {
    clientId: 'aethirax-mock-web',
    name: 'Aethirax Mock Web Client',
    type: 'confidential_web',
    redirectUris: [`${mockOrigin}/callback`],
    // apps/mock-client returns to /logged-out after RP-initiated logout.
    postLogoutRedirectUris: [`${mockOrigin}/logged-out`],
    returnUrls: [`${mockOrigin}/`],
    backchannelLogoutUri: mockBackchannel,
    allowedScopes: ['openid', 'profile', 'email', 'offline_access', 'account:profile.read', 'account:sessions.read', 'account:sessions.revoke', 'account:apps.read'],
    allowedResources: env.ACCOUNT_API_RESOURCE ? [env.ACCOUNT_API_RESOURCE] : [],
    allowInsecureLocalhost: true,
    branding: { display_name: 'Mock Web Client' },
  },
  {
    clientId: 'aethirax-mock-native',
    name: 'Aethirax Mock Native Client',
    type: 'native',
    redirectUris: ['http://127.0.0.1/callback', 'com.aethirax.mock:/callback'],
    branding: { display_name: 'Mock Native App' },
  },
];

for (const seed of seeds) {
  const existing = await clients.findByClientId(seed.clientId!);
  if (existing) {
    // Same values the registration validated (development seeds only).
    await clients.update(existing.id, {
      redirectUris: seed.redirectUris,
      postLogoutRedirectUris: seed.postLogoutRedirectUris ?? [],
      returnUrls: seed.returnUrls ?? [],
      ...(seed.allowedScopes && { allowedScopes: seed.allowedScopes }),
      allowedResources: seed.allowedResources ?? [],
      backchannelLogoutUri: seed.backchannelLogoutUri ?? null,
    });
    console.log(`[seed-dev-clients] ${seed.clientId} already exists — URIs, scopes and resources reconciled; secret unchanged`);
    continue;
  }
  const { client, clientSecret } = await registration.register(seed);
  console.log(`[seed-dev-clients] created ${client.clientId} (${client.type})`);
  if (clientSecret && stateFile && client.clientId === 'aethirax-mock-web') {
    mkdirSync(dirname(stateFile), { recursive: true });
    // Read by the mock-client container (another user); local test credentials only.
    writeFileSync(stateFile, JSON.stringify({ clientId: client.clientId, clientSecret, issuer: env.PUBLIC_ORIGIN, accountApi: env.ACCOUNT_API_RESOURCE ?? null }, null, 2), { mode: 0o644 });
    console.log(`  credentials written to ${stateFile}`);
  } else if (clientSecret) {
    console.log(`  client_secret (shown once): ${clientSecret}`);
  }
}
await disconnectPrisma();
