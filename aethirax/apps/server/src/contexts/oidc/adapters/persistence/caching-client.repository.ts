/**
 * Short-lived in-process cache of client registrations (§14.8): every token,
 * introspection and revocation request authenticates its client, and the
 * registration (with its URI lists and secrets) rarely changes.
 *
 * - Entries live for at most `ttlMs` (default 10 s) and the cache holds at
 *   most `maxEntries` clients.
 * - Writes through this repository invalidate that client at once; on other
 *   replicas a change (disable, secret rotation, URI edits) takes effect
 *   within the TTL. The `client:<id>` kill switch is checked separately and
 *   is the immediate stop.
 * - Secret expiry is re-checked against the clock on every read.
 */
import type { OAuthClient } from '../../domain/client.js';
import type { ClientPatch, ClientSecretRecord, IClientRepository, NewClientRecord } from '../../ports/oidc.ports.js';

interface Entry<T> {
  value: T;
  expiresAt: number;
}

export class CachingClientRepository implements IClientRepository {
  private readonly byClientId = new Map<string, Entry<OAuthClient | null>>();
  private readonly byId = new Map<string, Entry<OAuthClient | null>>();
  private readonly secrets = new Map<string, Entry<ClientSecretRecord[]>>();

  constructor(
    private readonly inner: IClientRepository,
    private readonly ttlMs = 10_000,
    private readonly maxEntries = 1_000,
    private readonly clock: () => number = Date.now,
  ) {}

  async findByClientId(clientId: string): Promise<OAuthClient | null> {
    return this.cached(this.byClientId, clientId, () => this.inner.findByClientId(clientId));
  }

  async findById(id: string): Promise<OAuthClient | null> {
    return this.cached(this.byId, id, () => this.inner.findById(id));
  }

  async activeSecrets(clientInternalId: string, now: Date): Promise<ClientSecretRecord[]> {
    const all = await this.cached(this.secrets, clientInternalId, () => this.inner.activeSecrets(clientInternalId, now));
    return all.filter((s) => !s.revokedAt && (!s.expiresAt || s.expiresAt > now));
  }

  async create(input: NewClientRecord): Promise<OAuthClient> {
    const client = await this.inner.create(input);
    this.invalidate(client.id, client.clientId);
    return client;
  }

  async addSecret(clientInternalId: string, secret: { secretHash: string; kid: string; expiresAt: Date | null }): Promise<string> {
    try {
      return await this.inner.addSecret(clientInternalId, secret);
    } finally {
      this.invalidate(clientInternalId);
    }
  }

  listAll(): Promise<OAuthClient[]> {
    return this.inner.listAll();
  }

  async update(clientInternalId: string, patch: ClientPatch): Promise<OAuthClient> {
    try {
      return await this.inner.update(clientInternalId, patch);
    } finally {
      this.invalidate(clientInternalId);
    }
  }

  async setStatus(clientInternalId: string, status: 'active' | 'disabled'): Promise<void> {
    try {
      await this.inner.setStatus(clientInternalId, status);
    } finally {
      this.invalidate(clientInternalId);
    }
  }

  async expireSecretsExcept(clientInternalId: string, keepIds: readonly string[], at: Date): Promise<void> {
    try {
      await this.inner.expireSecretsExcept(clientInternalId, keepIds, at);
    } finally {
      this.invalidate(clientInternalId);
    }
  }

  private async cached<T>(map: Map<string, Entry<T>>, key: string, load: () => Promise<T>): Promise<T> {
    const now = this.clock();
    const hit = map.get(key);
    if (hit && hit.expiresAt > now) return hit.value;
    const value = await load();
    if (map.size >= this.maxEntries) {
      // Evict the oldest insertion (Map keeps insertion order).
      const oldest = map.keys().next();
      if (!oldest.done) map.delete(oldest.value);
    }
    map.delete(key);
    map.set(key, { value, expiresAt: now + this.ttlMs });
    return value;
  }

  private invalidate(clientInternalId: string, clientId?: string): void {
    this.byId.delete(clientInternalId);
    this.secrets.delete(clientInternalId);
    if (clientId) {
      this.byClientId.delete(clientId);
      return;
    }
    for (const [key, entry] of this.byClientId) {
      if (entry.value?.id === clientInternalId) this.byClientId.delete(key);
    }
  }
}
