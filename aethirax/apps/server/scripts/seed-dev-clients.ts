/**
 * Seeds the development OAuth clients (idempotent):
 *
 *   aethirax-mock-web     confidential web client (client_secret_basic)
 *   aethirax-mock-native  native public client (PKCE, loopback redirect)
 *
 *   bun run db:seed:clients
 *
 * Refuses to run in production. The web client's secret is printed ONCE to
 * this terminal (it is stored only as a keyed hash); re-seeding an existing
 * client never prints or rotates a secret.
 */
import { validateEnv } from '../src/infrastructure/config/env.js';
import { getPrismaClient, disconnectPrisma } from '../src/adapters/outbound/persistence/prisma-client.js';
import { PrismaClientRepository } from '../src/contexts/oidc/adapters/persistence/prisma-oidc.repositories.js';
import { ClientRegistrationService, type RegisterClientInput } from '../src/contexts/oidc/application/client-registration.service.js';
import { resolveKeyRing } from '../src/shared/crypto/key-ring.js';

const env = validateEnv();
if (env.NODE_ENV === 'production') {
  console.error('[seed-dev-clients] refusing to seed development clients in production');
  process.exit(1);
}

const mockOrigin = process.env['MOCK_CLIENT_ORIGIN'] ?? 'http://localhost:4000';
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
    postLogoutRedirectUris: [`${mockOrigin}/`],
    returnUrls: [`${mockOrigin}/`],
    backchannelLogoutUri: `${mockOrigin}/backchannel-logout`,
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
  if (await clients.findByClientId(seed.clientId!)) {
    console.log(`[seed-dev-clients] ${seed.clientId} already exists — unchanged`);
    continue;
  }
  const { client, clientSecret } = await registration.register(seed);
  console.log(`[seed-dev-clients] created ${client.clientId} (${client.type})`);
  if (clientSecret) console.log(`  client_secret (shown once): ${clientSecret}`);
}
await disconnectPrisma();
