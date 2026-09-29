/**
 * Redis implementation of ISessionStore.
 * Sessions stored as JSON at key: session:{sessionId}
 * User session index at key: user_sessions:{userId} — a SORTED SET scored
 * by session expiry epoch (ms), not a plain SET. This lets validation and
 * listing opportunistically prune stale references (Priority 5) instead of
 * accumulating dead session IDs forever.
 * Session-version counter at key: user_session_version:{userId} — the
 * Redis-only hot path for O(1) revoke-all (Priority 5). The durable DB copy
 * on users.session_version is for cold-start recovery only and is never
 * read on the validation path.
 */
import type { ISessionStore } from '../../../ports/outbound/index.js';
import type { Session } from '../../../domain/entities/session.js';
import type { SessionData } from '../../../domain/entities/session.js';
import type Redis from 'ioredis';
import { SESSION_KEY_PREFIX, USER_SESSIONS_KEY_PREFIX } from '../../../shared/constants.js';

const USER_SESSION_VERSION_KEY_PREFIX = 'user_session_version';

export class RedisSessionStore implements ISessionStore {
  constructor(private readonly redis: Redis) {}

  async create(session: Session, ttlSeconds: number): Promise<void> {
    const key = this.sessionKey(session.sessionId);
    const data = JSON.stringify(session.toRedisData());
    await this.redis.setex(key, ttlSeconds, data);
  }

  async findById(sessionId: string): Promise<Session | null> {
    const raw = await this.redis.get(this.sessionKey(sessionId));
    if (!raw) return null;

    try {
      const data = JSON.parse(raw) as SessionData;
      // Import Session dynamically to avoid circular issues
      const { Session } = await import('../../../domain/entities/session.js');
      return new Session(data);
    } catch {
      return null;
    }
  }

  async refresh(sessionId: string, newTtlSeconds: number): Promise<void> {
    const key = this.sessionKey(sessionId);
    const raw = await this.redis.get(key);
    if (!raw) return;

    try {
      const data = JSON.parse(raw) as SessionData;
      if (newTtlSeconds <= 0) return;

      const now = new Date();
      const absoluteExpiresAt = new Date(data.absoluteExpiresAt ?? data.expiresAt);
      const remainingAbsoluteSeconds = Math.floor((absoluteExpiresAt.getTime() - now.getTime()) / 1000);
      if (remainingAbsoluteSeconds <= 0) {
        await this.revoke(sessionId, data.userId);
        return;
      }

      const effectiveTtlSeconds = Math.max(1, Math.min(newTtlSeconds, remainingAbsoluteSeconds));
      const lastSeenAt = now.toISOString();
      const expiresAt = new Date(now.getTime() + effectiveTtlSeconds * 1000).toISOString();
      const result = await this.redis.eval(
        REFRESH_SESSION_SCRIPT,
        1,
        key,
        effectiveTtlSeconds.toString(),
        lastSeenAt,
        expiresAt,
      ) as [number, string | null, string | null];
      if (result[0] <= 0) return;
      const userId = result[1] ?? data.userId;
      const updatedExpiresAt = result[2] ?? expiresAt;
      // Opportunistic pruning of stale sorted-set members on the hot path.
      await this.redis.zadd(this.userSessionsKey(userId), new Date(updatedExpiresAt).getTime(), sessionId);
      await this.extendIndexTtl(this.userSessionsKey(userId), effectiveTtlSeconds);
      await this.pruneExpiredSessions(userId);
    } catch {
      // Session data corrupted — ignore refresh
    }
  }

  async revoke(sessionId: string, userId: string): Promise<void> {
    const pipeline = this.redis.pipeline();
    pipeline.del(this.sessionKey(sessionId));
    pipeline.zrem(this.userSessionsKey(userId), sessionId);
    await pipeline.exec();
  }

  async revokeAll(userId: string): Promise<number> {
    const sessionIds = await this.redis.zrange(this.userSessionsKey(userId), 0, -1);

    if (sessionIds.length === 0) return 0;

    const pipeline = this.redis.pipeline();
    for (const sessionId of sessionIds) {
      pipeline.del(this.sessionKey(sessionId));
    }
    pipeline.del(this.userSessionsKey(userId));
    await pipeline.exec();

    return sessionIds.length;
  }

  async listByUserId(userId: string): Promise<SessionData[]> {
    await this.pruneExpiredSessions(userId);
    const sessionIds = await this.redis.zrange(this.userSessionsKey(userId), 0, -1);

    if (sessionIds.length === 0) return [];

    const pipeline = this.redis.pipeline();
    for (const id of sessionIds) {
      pipeline.get(this.sessionKey(id));
    }

    const results = await pipeline.exec();
    const sessions: SessionData[] = [];

    if (results) {
      for (const result of results) {
        const [err, raw] = result as [Error | null, string | null];
        if (!err && raw) {
          try {
            sessions.push(JSON.parse(raw) as SessionData);
          } catch {
            // Skip malformed session data
          }
        }
      }
    }

    return sessions;
  }

  async addToUserSessionSet(userId: string, sessionId: string, ttlSeconds: number): Promise<void> {
    const key = this.userSessionsKey(userId);
    const expiresAtMs = Date.now() + ttlSeconds * 1000;
    await this.redis.zadd(key, expiresAtMs, sessionId);
    await this.extendIndexTtl(key, ttlSeconds);
    await this.pruneExpiredSessions(userId);
  }

  async getUserSessionVersion(userId: string): Promise<number | null> {
    const raw = await this.redis.get(this.sessionVersionKey(userId));
    if (raw === null) return null;
    const parsed = Number.parseInt(raw, 10);
    return Number.isNaN(parsed) ? null : parsed;
  }

  async seedUserSessionVersion(userId: string, version: number): Promise<void> {
    // NX: never clobber a value a concurrent request may have already set
    // (e.g. via incrementUserSessionVersion racing a cold-start seed).
    await this.redis.set(this.sessionVersionKey(userId), version.toString(), 'NX');
  }

  async incrementUserSessionVersion(userId: string): Promise<number> {
    return this.redis.incr(this.sessionVersionKey(userId));
  }

  async rotate(oldSessionId: string | null, newSession: Session, ttlSeconds: number): Promise<void> {
    await this.create(newSession, ttlSeconds);
    await this.addToUserSessionSet(newSession.userId, newSession.sessionId, ttlSeconds);
    if (oldSessionId && oldSessionId !== newSession.sessionId) {
      await this.revoke(oldSessionId, newSession.userId);
    }
  }

  async recordStepUp(sessionId: string): Promise<void> {
    const key = this.sessionKey(sessionId);
    await this.redis.eval(RECORD_STEP_UP_SCRIPT, 1, key, new Date().toISOString());
  }

  /**
   * Flips emailVerified=true on every live session of the user. Sessions
   * snapshot the flag at creation, so without this a user who verifies
   * mid-session keeps presenting emailVerified=false to downstream services
   * until they log in again.
   */
  async markEmailVerified(userId: string): Promise<void> {
    await this.pruneExpiredSessions(userId);
    const sessionIds = await this.redis.zrange(this.userSessionsKey(userId), 0, -1);
    for (const id of sessionIds) {
      await this.redis.eval(MARK_EMAIL_VERIFIED_SCRIPT, 1, this.sessionKey(id));
    }
  }

  /**
   * Extends the user-session index TTL, never shortening it (EXPIRE GT,
   * Redis ≥7). A plain EXPIRE here would let a short-TTL login clobber the
   * TTL protecting a longer-lived remember-me session's index entry,
   * silently dropping that session from "active sessions" and revoke-all.
   * If the key somehow has no TTL (e.g. recreated by a bare ZADD after
   * expiring), GT is a no-op on infinite TTL — so set one explicitly.
   */
  private async extendIndexTtl(key: string, ttlSeconds: number): Promise<void> {
    const updated = await this.redis.expire(key, ttlSeconds, 'GT');
    if (!updated && (await this.redis.ttl(key)) === -1) {
      await this.redis.expire(key, ttlSeconds);
    }
  }

  /** Removes sorted-set members whose score (expiry epoch ms) is in the past. */
  private async pruneExpiredSessions(userId: string): Promise<void> {
    await this.redis.zremrangebyscore(this.userSessionsKey(userId), '-inf', Date.now());
  }

  private sessionKey(sessionId: string): string {
    return `${SESSION_KEY_PREFIX}:${sessionId}`;
  }

  private userSessionsKey(userId: string): string {
    return `${USER_SESSIONS_KEY_PREFIX}:${userId}`;
  }

  private sessionVersionKey(userId: string): string {
    return `${USER_SESSION_VERSION_KEY_PREFIX}:${userId}`;
  }
}

const REFRESH_SESSION_SCRIPT = `
  local raw = redis.call('GET', KEYS[1])
  if not raw then
    return {0, false, false}
  end

  local ok, data = pcall(cjson.decode, raw)
  if not ok or type(data) ~= 'table' then
    return {-1, false, false}
  end

  local absolute_expires_at = data['absoluteExpiresAt'] or data['expiresAt']
  if absolute_expires_at and absolute_expires_at <= ARGV[2] then
    redis.call('DEL', KEYS[1])
    return {-2, data['userId'] or false, false}
  end

  data['lastSeenAt'] = ARGV[2]
  data['expiresAt'] = ARGV[3]
  redis.call('SETEX', KEYS[1], tonumber(ARGV[1]), cjson.encode(data))
  return {1, data['userId'] or false, data['expiresAt'] or false}
`;

const RECORD_STEP_UP_SCRIPT = `
  local raw = redis.call('GET', KEYS[1])
  if not raw then
    return 0
  end

  local ok, data = pcall(cjson.decode, raw)
  if not ok or type(data) ~= 'table' then
    return -1
  end

  data['lastStepUpAt'] = ARGV[1]
  local ttl = redis.call('TTL', KEYS[1])
  if ttl <= 0 then
    ttl = 1
  end
  redis.call('SETEX', KEYS[1], ttl, cjson.encode(data))
  return 1
`;

const MARK_EMAIL_VERIFIED_SCRIPT = `
  local raw = redis.call('GET', KEYS[1])
  if not raw then
    return 0
  end

  local ok, data = pcall(cjson.decode, raw)
  if not ok or type(data) ~= 'table' then
    return -1
  end

  data['emailVerified'] = true
  local ttl = redis.call('TTL', KEYS[1])
  if ttl <= 0 then
    ttl = 1
  end
  redis.call('SETEX', KEYS[1], ttl, cjson.encode(data))
  return 1
`;
