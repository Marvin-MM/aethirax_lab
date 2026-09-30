/**
 * Integration tests — RedisCacheStore atomic primitives.
 *
 * `setIfGreater` is the guarantee that TOTP replay protection rests on. The
 * MFA use cases read the last accepted time step, verify the code, then claim
 * the step; if the claim were a plain write, two requests presenting the same
 * stolen code would both observe the older step and both succeed. Only an
 * atomic compare-and-set makes exactly one of them win, so it is tested here
 * against a real Redis rather than an in-memory stand-in that cannot exhibit
 * the interleaving.
 *
 * Requires a real Redis (docker compose up -d redis).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import Redis from 'ioredis';
import { RedisCacheStore, RedisRateLimiter } from '../../src/adapters/outbound/cache/redis-cache.js';

describe('RedisCacheStore.setIfGreater', () => {
  let redis: Redis;
  let store: RedisCacheStore;
  let key: string;

  beforeAll(() => {
    redis = new Redis(process.env['REDIS_URL'] ?? 'redis://localhost:6379', { maxRetriesPerRequest: 1 });
    store = new RedisCacheStore(redis);
  });

  afterAll(async () => {
    await redis.del(key);
    redis.disconnect();
  });

  test('the first claimant of a value wins and later equal or lower claims lose', async () => {
    key = `test:setifgreater:${crypto.randomUUID()}`;

    expect(await store.setIfGreater(key, 100, 60)).toBe(true);
    // A replay of the same step must lose — this is the TOTP replay case.
    expect(await store.setIfGreater(key, 100, 60)).toBe(false);
    // An older step must lose too, so a code from a previous window cannot be
    // used to walk the marker backwards.
    expect(await store.setIfGreater(key, 99, 60)).toBe(false);
    // Genuine progress still advances it.
    expect(await store.setIfGreater(key, 101, 60)).toBe(true);
    expect(await store.get(key)).toBe('101');
  });

  test('exactly one of many concurrent claims on the same value succeeds', async () => {
    key = `test:setifgreater:${crypto.randomUUID()}`;

    // Every one of these reads a key that does not yet hold the value, so a
    // read-then-write implementation would let all of them through.
    const claims = await Promise.all(
      Array.from({ length: 25 }, () => store.setIfGreater(key, 42, 60)),
    );

    expect(claims.filter(Boolean)).toHaveLength(1);
    expect(await store.get(key)).toBe('42');
  });

  test('sets the key when it does not exist and applies the TTL', async () => {
    key = `test:setifgreater:${crypto.randomUUID()}`;

    expect(await store.setIfGreater(key, 7, 60)).toBe(true);
    const ttl = await redis.ttl(key);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(60);
  });
});

describe('RedisRateLimiter (sliding window, §14.2)', () => {
  let redis: Redis;
  let limiter: RedisRateLimiter;

  beforeAll(() => {
    redis = new Redis(process.env['REDIS_URL'] ?? 'redis://localhost:6379', { maxRetriesPerRequest: 1, keyPrefix: 'aethirax:' });
    limiter = new RedisRateLimiter(redis);
  });

  afterAll(() => {
    redis.disconnect();
  });

  test('allows exactly `max` requests under concurrency, then refuses', async () => {
    const key = `test:sliding:${crypto.randomUUID()}`;
    const results = await Promise.all(Array.from({ length: 20 }, () => limiter.check(key, 7, 60_000)));
    expect(results.filter((r) => r.allowed)).toHaveLength(7);
    expect((await limiter.check(key, 7, 60_000)).allowed).toBe(false);
  });

  test('the previous window keeps counting, weighted by its remaining overlap', async () => {
    const key = `test:sliding:${crypto.randomUUID()}`;
    const windowMs = 1000;
    const index = 1_000_000;
    // 25% into the current window: 75% of the previous window still counts.
    const clocked = new RedisRateLimiter(redis, () => index * windowMs + 250);
    await redis.set(`rate:${key}:${index - 1}`, '8', 'PX', 60_000);
    // Estimate starts at 8 × 0.75 = 6, so exactly 4 more fit under a max of 10.
    const results = [];
    for (let i = 0; i < 6; i++) results.push((await clocked.check(key, 10, windowMs)).allowed);
    expect(results).toEqual([true, true, true, true, false, false]);
    // Refused requests do not extend the block.
    expect(await redis.get(`rate:${key}:${index}`)).toBe('4');
    // Later in the window the previous window weighs less: room again.
    const later = new RedisRateLimiter(redis, () => index * windowMs + 900);
    expect((await later.check(key, 10, windowMs)).allowed).toBe(true);
  });

  test('reset clears the key', async () => {
    const key = `test:sliding:${crypto.randomUUID()}`;
    for (let i = 0; i < 3; i++) await limiter.check(key, 3, 60_000);
    expect((await limiter.check(key, 3, 60_000)).allowed).toBe(false);
    await limiter.reset(key);
    expect((await limiter.check(key, 3, 60_000)).allowed).toBe(true);
  });
});
