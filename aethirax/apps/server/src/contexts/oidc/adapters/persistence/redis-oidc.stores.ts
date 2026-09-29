/**
 * Redis adapters for short-lived OIDC state (keys namespaced `aethirax:`):
 *   code:{sha256}      authorization code data, 60 s, consumed with GETDEL
 *   code_used:{sha256} → grant id of a redeemed code (replay revocation)
 *   at:{jti}           → grant id of an access token (introspection)
 *   at_deny:{jti}      revoked access tokens, until they expire
 *   rt_grace:{sha256}  encrypted successor response for the grace window
 */
import type Redis from 'ioredis';
import type {
  AuthorizationCodeData,
  IAccessTokenRegistry,
  IAuthorizationCodeStore,
  IRefreshGraceCache,
} from '../../ports/oidc.ports.js';
import { decryptWithKeyRing, encryptWithKeyRing } from '../../../../shared/crypto/encryption.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';

export class RedisAuthorizationCodeStore implements IAuthorizationCodeStore {
  constructor(private readonly redis: Redis) {}

  async save(codeHash: string, data: AuthorizationCodeData, ttlSeconds: number): Promise<void> {
    await this.redis.set(`code:${codeHash}`, JSON.stringify(data), 'EX', ttlSeconds, 'NX');
  }

  async consume(codeHash: string): Promise<AuthorizationCodeData | null> {
    const raw = await this.redis.getdel(`code:${codeHash}`);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as AuthorizationCodeData;
    } catch {
      return null;
    }
  }

  async markRedeemed(codeHash: string, grantId: string, ttlSeconds: number): Promise<void> {
    await this.redis.set(`code_used:${codeHash}`, grantId, 'EX', ttlSeconds);
  }

  redeemedGrant(codeHash: string): Promise<string | null> {
    return this.redis.get(`code_used:${codeHash}`);
  }
}

export class RedisAccessTokenRegistry implements IAccessTokenRegistry {
  constructor(private readonly redis: Redis) {}

  async register(jti: string, grantId: string, ttlSeconds: number): Promise<void> {
    await this.redis.set(`at:${jti}`, grantId, 'EX', Math.max(1, ttlSeconds));
  }

  grantOf(jti: string): Promise<string | null> {
    return this.redis.get(`at:${jti}`);
  }

  async deny(jti: string, ttlSeconds: number): Promise<void> {
    await this.redis.set(`at_deny:${jti}`, '1', 'EX', Math.max(1, ttlSeconds));
  }

  async isDenied(jti: string): Promise<boolean> {
    return (await this.redis.exists(`at_deny:${jti}`)) === 1;
  }
}

/** The cached successor contains live tokens, so it is stored encrypted. */
export class RedisRefreshGraceCache implements IRefreshGraceCache {
  constructor(private readonly redis: Redis, private readonly key: KeyLike) {}

  async put(previousTokenHash: string, response: string, ttlSeconds: number): Promise<void> {
    await this.redis.set(`rt_grace:${previousTokenHash}`, await encryptWithKeyRing(response, this.key), 'EX', Math.max(1, ttlSeconds));
  }

  async get(previousTokenHash: string): Promise<string | null> {
    const raw = await this.redis.get(`rt_grace:${previousTokenHash}`);
    if (!raw) return null;
    try {
      return await decryptWithKeyRing(raw, this.key);
    } catch {
      return null;
    }
  }
}
