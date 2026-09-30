/** `wa_chal:{ceremony}:{binding}` → JSON challenge record; single use (GETDEL). */
import type Redis from 'ioredis';
import type { IWebAuthnChallengeStore, StoredChallenge, WebAuthnCeremony } from '../../ports/passkey.ports.js';

export class RedisWebAuthnChallengeStore implements IWebAuthnChallengeStore {
  constructor(private readonly redis: Redis) {}

  async put(ceremony: WebAuthnCeremony, binding: string, value: StoredChallenge, ttlSeconds: number): Promise<void> {
    await this.redis.set(`wa_chal:${ceremony}:${binding}`, JSON.stringify(value), 'EX', ttlSeconds);
  }

  async take(ceremony: WebAuthnCeremony, binding: string): Promise<StoredChallenge | null> {
    const raw = await this.redis.getdel(`wa_chal:${ceremony}:${binding}`);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as StoredChallenge;
    } catch {
      return null;
    }
  }
}
