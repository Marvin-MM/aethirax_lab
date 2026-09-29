/**
 * Redis-backed rate limiter using a sliding window counter.
 * Key format: rate:{key}
 * Uses INCR + EXPIRE for atomic counter increment.
 */
import type { IRateLimiter, RateLimitResult } from '../../../ports/outbound/index.js';
import type Redis from 'ioredis';

export class RedisRateLimiter implements IRateLimiter {
  constructor(private readonly redis: Redis) {}

  async check(key: string, max: number, windowMs: number): Promise<RateLimitResult> {
    const redisKey = `rate:${key}`;
    const windowSeconds = Math.ceil(windowMs / 1000);

    // Lua script for atomic INCR + set TTL only if key is new
    const luaScript = `
      local current = redis.call('INCR', KEYS[1])
      if current == 1 then
        redis.call('EXPIRE', KEYS[1], ARGV[1])
      end
      local ttl = redis.call('TTL', KEYS[1])
      return {current, ttl}
    `;

    const result = (await this.redis.eval(luaScript, 1, redisKey, windowSeconds.toString())) as [number, number];
    const count = result[0]!;
    const ttl = result[1]!;

    const resetAt = new Date(Date.now() + ttl * 1000);
    const remaining = Math.max(0, max - count);

    return {
      allowed: count <= max,
      remaining,
      resetAt,
    };
  }

  async reset(key: string): Promise<void> {
    await this.redis.del(`rate:${key}`);
  }
}

/**
 * Redis-backed login attempt tracker — progressive backoff (Priority 8),
 * not a flat lockout. A flat lock after N failures lets an attacker lock
 * out a victim just by deliberately failing their login a few times.
 * Instead, each failure beyond LOGIN_BACKOFF_THRESHOLD sets a short,
 * exponentially-growing "locked until" deadline (capped at
 * LOGIN_BACKOFF_MAX_SECONDS) — escalating, but the legitimate owner is
 * never permanently blocked.
 * Key format: login_attempts:{email} (rolling failure count),
 *             login_backoff:{email} (current lockout deadline, if any)
 */
import type { ILoginAttemptTracker } from '../../../ports/outbound/index.js';
import {
  LOGIN_ATTEMPTS_KEY_PREFIX,
  LOGIN_BACKOFF_THRESHOLD,
  LOGIN_BACKOFF_BASE_SECONDS,
  LOGIN_BACKOFF_MAX_SECONDS,
  LOGIN_ATTEMPT_COUNT_TTL_SECONDS,
} from '../../../shared/constants.js';

export class RedisLoginAttemptTracker implements ILoginAttemptTracker {
  constructor(private readonly redis: Redis) {}

  async increment(email: string): Promise<number> {
    const key = this.countKey(email);

    const luaScript = `
      local current = redis.call('INCR', KEYS[1])
      if current == 1 then
        redis.call('EXPIRE', KEYS[1], ARGV[1])
      end
      return current
    `;

    const count = (await this.redis.eval(
      luaScript,
      1,
      key,
      LOGIN_ATTEMPT_COUNT_TTL_SECONDS.toString(),
    )) as number;

    if (count > LOGIN_BACKOFF_THRESHOLD) {
      const backoffSeconds = Math.min(
        LOGIN_BACKOFF_MAX_SECONDS,
        LOGIN_BACKOFF_BASE_SECONDS * 2 ** (count - LOGIN_BACKOFF_THRESHOLD - 1),
      );
      await this.redis.setex(this.backoffKey(email), backoffSeconds, '1');
    }

    return count;
  }

  async getCount(email: string): Promise<number> {
    const raw = await this.redis.get(this.countKey(email));
    return raw ? parseInt(raw, 10) : 0;
  }

  async reset(email: string): Promise<void> {
    await this.redis.del(this.countKey(email), this.backoffKey(email));
  }

  /** True only while the current escalating backoff window is active — never a permanent lock. */
  async isLocked(email: string): Promise<boolean> {
    const exists = await this.redis.exists(this.backoffKey(email));
    return exists > 0;
  }

  private countKey(email: string): string {
    return `${LOGIN_ATTEMPTS_KEY_PREFIX}:${email}`;
  }

  private backoffKey(email: string): string {
    return `login_backoff:${email}`;
  }
}

/**
 * Generic Redis cache store for OAuth state, PKCE, OTP attempts, known IPs.
 */
import type { ICacheStore } from '../../../ports/outbound/index.js';

export class RedisCacheStore implements ICacheStore {
  constructor(private readonly redis: Redis) {}

  async set(key: string, value: string, ttlSeconds: number): Promise<void> {
    await this.redis.setex(key, ttlSeconds, value);
  }

  async get(key: string): Promise<string | null> {
    return this.redis.get(key);
  }

  async getDel(key: string): Promise<string | null> {
    return this.redis.getdel(key);
  }

  async del(key: string): Promise<void> {
    await this.redis.del(key);
  }

  async sAdd(key: string, member: string, ttlSeconds?: number): Promise<void> {
    await this.redis.sadd(key, member);
    if (ttlSeconds) {
      await this.redis.expire(key, ttlSeconds);
    }
  }

  async sMembers(key: string): Promise<string[]> {
    return this.redis.smembers(key);
  }

  async sRem(key: string, member: string): Promise<void> {
    await this.redis.srem(key, member);
  }

  async exists(key: string): Promise<boolean> {
    const count = await this.redis.exists(key);
    return count > 0;
  }

  async setIfGreater(key: string, value: number, ttlSeconds: number): Promise<boolean> {
    // Compare-and-set in one round trip. Returning 0 means another request
    // already claimed this value or a later one, so the caller must treat its
    // own attempt as a replay.
    const luaScript = `
      local current = redis.call('GET', KEYS[1])
      if current and tonumber(current) >= tonumber(ARGV[1]) then
        return 0
      end
      redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
      return 1
    `;
    const result = (await this.redis.eval(luaScript, 1, key, value.toString(), ttlSeconds.toString())) as number;
    return result === 1;
  }

  async incr(key: string, ttlSeconds?: number): Promise<number> {
    const luaScript = ttlSeconds
      ? `
        local current = redis.call('INCR', KEYS[1])
        if current == 1 then
          redis.call('EXPIRE', KEYS[1], ARGV[1])
        end
        return current
      `
      : `return redis.call('INCR', KEYS[1])`;

    const result = (await this.redis.eval(
      luaScript,
      1,
      key,
      ...(ttlSeconds ? [ttlSeconds.toString()] : []),
    )) as number;

    return result;
  }
}
