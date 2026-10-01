import { describe, expect, test } from 'bun:test';
import { CachingClientRepository } from '../../../src/contexts/oidc/adapters/persistence/caching-client.repository.js';
import type { ClientSecretRecord, IClientRepository } from '../../../src/contexts/oidc/ports/oidc.ports.js';
import type { OAuthClient } from '../../../src/contexts/oidc/domain/client.js';

function fakeRepo() {
  const calls = { byClientId: 0, secrets: 0 };
  const client = { id: 'internal-1', clientId: 'cl_1', status: 'active' } as unknown as OAuthClient;
  let secrets: ClientSecretRecord[] = [{ id: 's1', secretHash: 'h', kid: 'v1', expiresAt: null, revokedAt: null }];
  const repo: IClientRepository = {
    findByClientId: async (id) => { calls.byClientId++; return id === 'cl_1' ? client : null; },
    findById: async () => client,
    activeSecrets: async () => { calls.secrets++; return secrets; },
    create: async () => client,
    addSecret: async () => 's2',
    listAll: async () => [client],
    update: async () => client,
    setStatus: async () => undefined,
    expireSecretsExcept: async () => undefined,
  };
  return { repo, calls, setSecrets: (next: ClientSecretRecord[]) => { secrets = next; } };
}

describe('CachingClientRepository', () => {
  test('serves repeated lookups from memory within the TTL, then reloads', async () => {
    let now = 0;
    const { repo, calls } = fakeRepo();
    const cache = new CachingClientRepository(repo, 10_000, 100, () => now);
    await cache.findByClientId('cl_1');
    await cache.findByClientId('cl_1');
    expect(calls.byClientId).toBe(1);
    now = 10_001;
    await cache.findByClientId('cl_1');
    expect(calls.byClientId).toBe(2);
  });

  test('writes invalidate the client at once', async () => {
    const { repo, calls } = fakeRepo();
    const cache = new CachingClientRepository(repo);
    await cache.findByClientId('cl_1');
    await cache.activeSecrets('internal-1', new Date());
    await cache.setStatus('internal-1', 'disabled');
    await cache.findByClientId('cl_1');
    await cache.activeSecrets('internal-1', new Date());
    expect(calls.byClientId).toBe(2);
    expect(calls.secrets).toBe(2);
  });

  test('a cached secret past its expiry is no longer returned', async () => {
    let now = 0;
    const { repo, setSecrets } = fakeRepo();
    setSecrets([{ id: 's1', secretHash: 'h', kid: 'v1', expiresAt: new Date(5_000), revokedAt: null }]);
    const cache = new CachingClientRepository(repo, 10_000, 100, () => now);
    expect(await cache.activeSecrets('internal-1', new Date(1_000))).toHaveLength(1);
    now = 6_000;
    expect(await cache.activeSecrets('internal-1', new Date(6_000))).toHaveLength(0);
  });

  test('holds at most maxEntries clients', async () => {
    const { repo, calls } = fakeRepo();
    const cache = new CachingClientRepository(repo, 10_000, 2);
    await cache.findByClientId('a');
    await cache.findByClientId('b');
    await cache.findByClientId('c');
    await cache.findByClientId('a');
    expect(calls.byClientId).toBe(4);
  });
});
