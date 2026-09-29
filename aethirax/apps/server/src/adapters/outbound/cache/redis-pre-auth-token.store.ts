/**
 * Pre-auth token store (Priority 11).
 *
 * Issued after password verification succeeds for an MFA-enabled account,
 * before a real session exists. Opaque random token; only its SHA-256
 * hash is stored in Redis, under a namespace (`pre_auth:`) entirely
 * separate from sessions (`session:`) — this token can never be read by
 * the session middleware, so it cannot reach authenticated routes no
 * matter what. Single-use (deleted on consume), TTL 5 minutes, with its
 * own attempt counter independent of the OTP/login ones.
 */
import { createHash, randomBytes } from 'node:crypto';
import type Redis from 'ioredis';
import type { IPreAuthTokenStore, PreAuthTokenData } from '../../../ports/outbound/index.js';

const PRE_AUTH_KEY_PREFIX = 'pre_auth';
const PRE_AUTH_ATTEMPTS_KEY_PREFIX = 'pre_auth_attempts';

function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

export class RedisPreAuthTokenStore implements IPreAuthTokenStore {
  constructor(private readonly redis: Redis) {}

  async create(data: PreAuthTokenData, ttlSeconds: number): Promise<string> {
    const token = randomBytes(32).toString('base64url');
    const hash = hashToken(token);
    await this.redis.setex(`${PRE_AUTH_KEY_PREFIX}:${hash}`, ttlSeconds, JSON.stringify(data));
    return token;
  }

  async get(token: string): Promise<PreAuthTokenData | null> {
    const raw = await this.redis.get(`${PRE_AUTH_KEY_PREFIX}:${hashToken(token)}`);
    if (!raw) return null;

    try {
      return JSON.parse(raw) as PreAuthTokenData;
    } catch {
      return null;
    }
  }

  async destroy(token: string): Promise<void> {
    const hash = hashToken(token);
    await this.redis.del(`${PRE_AUTH_KEY_PREFIX}:${hash}`, `${PRE_AUTH_ATTEMPTS_KEY_PREFIX}:${hash}`);
  }

  async incrementAttempts(token: string): Promise<number> {
    const hash = hashToken(token);
    const key = `${PRE_AUTH_ATTEMPTS_KEY_PREFIX}:${hash}`;
    const luaScript = `
      local current = redis.call('INCR', KEYS[1])
      if current == 1 then
        redis.call('EXPIRE', KEYS[1], ARGV[1])
      end
      return current
    `;
    return this.redis.eval(luaScript, 1, key, '300') as Promise<number>;
  }
}
