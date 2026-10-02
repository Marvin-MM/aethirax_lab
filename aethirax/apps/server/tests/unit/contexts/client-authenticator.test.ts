import { describe, expect, test } from 'bun:test';
import { ClientAuthenticator, hashClientSecret } from '../../../src/contexts/oidc/application/client-authenticator.js';
import type { IClientRepository } from '../../../src/contexts/oidc/ports/oidc.ports.js';
import type { OAuthClient } from '../../../src/contexts/oidc/domain/client.js';

const KEY = 'k'.repeat(32);
const SECRET = 'a-client-secret-of-sufficient-length';

function repo(clientId: string): IClientRepository {
  const client = { id: 'internal', clientId, status: 'active', tokenEndpointAuthMethod: 'client_secret_basic' } as unknown as OAuthClient;
  const stored = hashClientSecret(SECRET, KEY);
  return {
    findByClientId: async (id: string) => (id === clientId ? client : null),
    activeSecrets: async () => [{ id: 's', secretHash: stored.hash, kid: stored.kid, expiresAt: null, revokedAt: null }],
  } as unknown as IClientRepository;
}

const basic = (id: string, secret: string) => `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;

describe('client authentication', () => {
  test('client_secret_basic works; client_secret_post is refused', async () => {
    const auth = new ClientAuthenticator(repo('web'), KEY);
    expect((await auth.authenticate(basic('web', SECRET), new URLSearchParams())).clientId).toBe('web');
    await expect(auth.authenticate(null, new URLSearchParams({ client_id: 'web', client_secret: SECRET }))).rejects.toThrow();
  });

  test('client_secret_post only for conformance-test clients, and never mixed with Basic', async () => {
    const auth = new ClientAuthenticator(repo('conf'), KEY, ['conf']);
    expect((await auth.authenticate(null, new URLSearchParams({ client_id: 'conf', client_secret: SECRET }))).clientId).toBe('conf');
    await expect(auth.authenticate(null, new URLSearchParams({ client_id: 'conf', client_secret: 'wrong-secret' }))).rejects.toThrow();
    await expect(auth.authenticate(basic('conf', SECRET), new URLSearchParams({ client_id: 'conf', client_secret: SECRET }))).rejects.toThrow();
  });
});
