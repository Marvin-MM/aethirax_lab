import { describe, expect, it } from 'bun:test';
import { RedisSessionStore } from '../../../src/adapters/outbound/cache/redis-session.store.js';
import { Session } from '../../../src/domain/entities/session.js';
import type Redis from 'ioredis';

class FakeRedis {
  readonly values = new Map<string, string>();
  readonly ttls = new Map<string, number>();

  async setex(key: string, ttlSeconds: number, value: string): Promise<void> {
    if (ttlSeconds <= 0) throw new Error(`invalid SETEX ttl ${ttlSeconds}`);
    this.values.set(key, value);
    this.ttls.set(key, ttlSeconds);
  }

  async get(key: string): Promise<string | null> {
    return this.values.get(key) ?? null;
  }

  async eval(script: string, _keyCount: number, key: string, ...args: string[]): Promise<unknown> {
    const raw = this.values.get(key);
    if (!raw) return script.includes('lastSeenAt') ? [0, null, null] : 0;
    const data = JSON.parse(raw) as Record<string, unknown>;

    if (script.includes("data['lastSeenAt']")) {
      const [ttl, lastSeenAt, expiresAt] = args;
      const absoluteExpiresAt = String(data['absoluteExpiresAt'] ?? data['expiresAt']);
      if (absoluteExpiresAt <= lastSeenAt!) {
        this.values.delete(key);
        return [-2, data['userId'] ?? null, null];
      }
      data['lastSeenAt'] = lastSeenAt;
      data['expiresAt'] = expiresAt;
      await this.setex(key, Number(ttl), JSON.stringify(data));
      return [1, data['userId'] ?? null, data['expiresAt'] ?? null];
    }

    data['lastStepUpAt'] = args[0];
    await this.setex(key, Math.max(1, this.ttls.get(key) ?? 1), JSON.stringify(data));
    return 1;
  }

  async zadd(): Promise<void> {}
  async zremrangebyscore(): Promise<void> {}
  async zrem(): Promise<void> {}
  async expire(): Promise<number> { return 1; }
  async ttl(): Promise<number> { return 60; }

  pipeline() {
    return {
      del: (key: string) => {
        this.values.delete(key);
        return this;
      },
      zrem: () => this,
      exec: async () => [],
    };
  }
}

function readSession(redis: FakeRedis, sessionId: string) {
  const raw = redis.values.get(`session:${sessionId}`);
  if (!raw) throw new Error('missing session');
  return JSON.parse(raw) as ReturnType<Session['toRedisData']>;
}

describe('RedisSessionStore atomic session updates', () => {
  it('refresh preserves a step-up marker written by recordStepUp', async () => {
    const redis = new FakeRedis();
    const store = new RedisSessionStore(redis as unknown as Redis);
    const session = Session.create({
      userId: 'user-1',
      email: 'user@example.com',
      userAgent: 'test',
      ipAddress: '127.0.0.1',
      ttlSeconds: 60,
    });

    await store.create(session, 60);
    await store.recordStepUp(session.sessionId);
    const steppedUp = readSession(redis, session.sessionId);
    await store.refresh(session.sessionId, 120);
    const refreshed = readSession(redis, session.sessionId);

    expect(refreshed.lastStepUpAt).toBe(steppedUp.lastStepUpAt);
    expect(new Date(refreshed.expiresAt).getTime()).toBeGreaterThan(new Date(steppedUp.expiresAt).getTime());
  });

  it('recordStepUp preserves refreshed idle fields', async () => {
    const redis = new FakeRedis();
    const store = new RedisSessionStore(redis as unknown as Redis);
    const session = Session.create({
      userId: 'user-1',
      email: 'user@example.com',
      userAgent: 'test',
      ipAddress: '127.0.0.1',
      ttlSeconds: 60,
    });

    await store.create(session, 60);
    await store.refresh(session.sessionId, 120);
    const refreshed = readSession(redis, session.sessionId);
    await store.recordStepUp(session.sessionId);
    const steppedUp = readSession(redis, session.sessionId);

    expect(steppedUp.lastSeenAt).toBe(refreshed.lastSeenAt);
    expect(steppedUp.expiresAt).toBe(refreshed.expiresAt);
    expect(steppedUp.lastStepUpAt).toBeString();
  });

  it('refresh still respects the absolute session cap and never writes SETEX 0', async () => {
    const redis = new FakeRedis();
    const store = new RedisSessionStore(redis as unknown as Redis);
    const session = Session.create({
      userId: 'user-1',
      email: 'user@example.com',
      userAgent: 'test',
      ipAddress: '127.0.0.1',
      ttlSeconds: 60,
      absoluteTtlSeconds: 10,
    });

    await store.create(session, 60);
    await store.refresh(session.sessionId, 3600);
    const refreshed = readSession(redis, session.sessionId);

    expect(new Date(refreshed.expiresAt).getTime()).toBeLessThanOrEqual(session.absoluteExpiresAt.getTime());
  });
});
