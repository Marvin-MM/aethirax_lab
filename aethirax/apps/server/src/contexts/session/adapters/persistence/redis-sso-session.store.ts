/**
 * Redis SSO session store (keys are namespaced `aethirax:` by the client).
 *
 *   sess:{sha256(secret)}  HASH  c=core JSON, a=auth JSON, ev=0|1,
 *                                ls=lastSeen ms, ie=idle-expiry ms,
 *                                ab=absolute-expiry ms, id=idle seconds,
 *                                u=userId, h=handle
 *   sess_h:{handle}        STRING → secret hash (same expiry)
 *   user_sessions:{userId} ZSET  member=handle, score=idle-expiry ms
 *   user_session_version:{userId}  revoke-all counter
 *
 * Mutable scalars live in their own hash fields, so Lua scripts never
 * decode/re-encode JSON (cjson would turn empty arrays into objects).
 */
import type Redis from 'ioredis';
import type { AuthenticationContextData } from '../../../credential/domain/authentication-context.js';
import type { SsoSessionCore, SsoSessionState } from '../../domain/sso-session.js';
import type { ISsoSessionStore, LegacySessionRecord } from '../../ports/sso-session-store.port.js';

const sessKey = (hash: string): string => `sess:${hash}`;
const handleKey = (handle: string): string => `sess_h:${handle}`;
const userIndexKey = (userId: string): string => `user_sessions:${userId}`;
const versionKey = (userId: string): string => `user_session_version:${userId}`;
const legacyKey = (id: string): string => `session:${id}`;

// KEYS[1]=sess key; ARGV[1]=now ms, ARGV[2]=min interval ms, ARGV[3]=key prefix
const TOUCH_SCRIPT = `
local f = redis.call('HMGET', KEYS[1], 'ls', 'ab', 'id', 'u', 'h')
if not f[2] then return 0 end
local now = tonumber(ARGV[1])
local abs = tonumber(f[2])
if now >= abs then return -1 end
local last = tonumber(f[1]) or 0
if now - last < tonumber(ARGV[2]) then return 1 end
local idle = tonumber(f[3]) * 1000
local ie = now + idle
if ie > abs then ie = abs end
redis.call('HSET', KEYS[1], 'ls', tostring(now), 'ie', tostring(ie))
redis.call('PEXPIREAT', KEYS[1], ie)
redis.call('PEXPIREAT', ARGV[3] .. 'sess_h:' .. f[5], ie)
redis.call('ZADD', ARGV[3] .. 'user_sessions:' .. f[4], ie, f[5])
return 2
`;

// KEYS[1]=old sess key, KEYS[2]=new sess key; ARGV[1]=key prefix, ARGV[2]=new secret hash
const REKEY_SCRIPT = `
local h = redis.call('HGET', KEYS[1], 'h')
if not h then return 0 end
redis.call('RENAME', KEYS[1], KEYS[2])
redis.call('SET', ARGV[1] .. 'sess_h:' .. h, ARGV[2], 'KEEPTTL')
return 1
`;

export class RedisSsoSessionStore implements ISsoSessionStore {
  /** `keyPrefix` must match the client's ioredis keyPrefix (Lua builds two derived keys). */
  constructor(private readonly redis: Redis, private readonly keyPrefix: string) {}

  async create(secretHash: string, state: SsoSessionState): Promise<void> {
    const ieMs = Date.parse(state.idleExpiresAt);
    const abMs = Date.parse(state.core.absoluteExpiresAt);
    const multi = this.redis.multi();
    multi.hset(sessKey(secretHash), {
      c: JSON.stringify(state.core),
      a: JSON.stringify(state.auth),
      ev: state.emailVerified ? '1' : '0',
      ls: String(Date.parse(state.lastSeenAt)),
      ie: String(ieMs),
      ab: String(abMs),
      id: String(state.core.idleSeconds),
      u: state.core.userId,
      h: state.core.handle,
    });
    multi.pexpireat(sessKey(secretHash), ieMs);
    multi.set(handleKey(state.core.handle), secretHash, 'PXAT', ieMs);
    multi.zadd(userIndexKey(state.core.userId), ieMs, state.core.handle);
    multi.pexpireat(userIndexKey(state.core.userId), abMs, 'GT');
    multi.zremrangebyscore(userIndexKey(state.core.userId), '-inf', Date.now());
    await multi.exec();
    // PEXPIREAT GT is a no-op when the index has no TTL yet.
    if ((await this.redis.pttl(userIndexKey(state.core.userId))) < 0) {
      await this.redis.pexpireat(userIndexKey(state.core.userId), abMs);
    }
  }

  async getBySecretHash(secretHash: string): Promise<SsoSessionState | null> {
    return this.read(sessKey(secretHash));
  }

  async getByHandle(handle: string): Promise<{ secretHash: string; state: SsoSessionState } | null> {
    const secretHash = await this.redis.get(handleKey(handle));
    if (!secretHash) return null;
    const state = await this.read(sessKey(secretHash));
    return state ? { secretHash, state } : null;
  }

  async touch(secretHash: string, nowMs: number, minIntervalMs: number): Promise<boolean> {
    const result = (await this.redis.eval(TOUCH_SCRIPT, 1, sessKey(secretHash), String(nowMs), String(minIntervalMs), this.keyPrefix)) as number;
    return result > 0;
  }

  async setAuthContext(secretHash: string, auth: AuthenticationContextData): Promise<void> {
    // HSET on a missing key would recreate it without a TTL: only update live sessions.
    if (await this.redis.exists(sessKey(secretHash))) {
      await this.redis.hset(sessKey(secretHash), 'a', JSON.stringify(auth));
    }
  }

  async rekey(oldSecretHash: string, newSecretHash: string): Promise<boolean> {
    const result = (await this.redis.eval(REKEY_SCRIPT, 2, sessKey(oldSecretHash), sessKey(newSecretHash), this.keyPrefix, newSecretHash)) as number;
    return result === 1;
  }

  async revoke(handle: string): Promise<string | null> {
    const secretHash = await this.redis.get(handleKey(handle));
    if (!secretHash) return null;
    const userId = await this.redis.hget(sessKey(secretHash), 'u');
    const multi = this.redis.multi().del(sessKey(secretHash)).del(handleKey(handle));
    if (userId) multi.zrem(userIndexKey(userId), handle);
    await multi.exec();
    return userId;
  }

  async revokeAllForUser(userId: string, exceptHandle?: string): Promise<string[]> {
    const handles = (await this.redis.zrange(userIndexKey(userId), 0, -1)).filter((h) => h !== exceptHandle);
    const revoked: string[] = [];
    for (const handle of handles) {
      const secretHash = await this.redis.get(handleKey(handle));
      const multi = this.redis.multi().del(handleKey(handle)).zrem(userIndexKey(userId), handle);
      if (secretHash) multi.del(sessKey(secretHash));
      await multi.exec();
      if (secretHash) revoked.push(handle);
    }
    return revoked;
  }

  async listForUser(userId: string): Promise<SsoSessionState[]> {
    await this.redis.zremrangebyscore(userIndexKey(userId), '-inf', Date.now());
    const handles = await this.redis.zrange(userIndexKey(userId), 0, -1);
    const states: SsoSessionState[] = [];
    for (const handle of handles) {
      const found = await this.getByHandle(handle);
      if (found) states.push(found.state);
      else await this.redis.zrem(userIndexKey(userId), handle);
    }
    return states;
  }

  async markEmailVerified(userId: string): Promise<void> {
    const handles = await this.redis.zrange(userIndexKey(userId), 0, -1);
    for (const handle of handles) {
      const secretHash = await this.redis.get(handleKey(handle));
      if (secretHash && (await this.redis.exists(sessKey(secretHash)))) {
        await this.redis.hset(sessKey(secretHash), 'ev', '1');
      }
    }
  }

  async getUserVersion(userId: string): Promise<number | null> {
    const raw = await this.redis.get(versionKey(userId));
    if (raw === null) return null;
    const parsed = Number.parseInt(raw, 10);
    return Number.isNaN(parsed) ? null : parsed;
  }

  async seedUserVersion(userId: string, version: number): Promise<void> {
    await this.redis.set(versionKey(userId), String(version), 'NX');
  }

  incrementUserVersion(userId: string): Promise<number> {
    return this.redis.incr(versionKey(userId));
  }

  async takeLegacyRecord(legacySessionId: string): Promise<LegacySessionRecord | null> {
    const raw = await this.redis.getdel(legacyKey(legacySessionId));
    if (!raw) return null;
    try {
      const record = JSON.parse(raw) as LegacySessionRecord;
      await this.redis.zrem(userIndexKey(record.userId), legacySessionId);
      return record;
    } catch {
      return null;
    }
  }

  private async read(key: string): Promise<SsoSessionState | null> {
    const f = await this.redis.hgetall(key);
    if (!f['c'] || !f['a']) return null;
    try {
      return {
        core: JSON.parse(f['c']) as SsoSessionCore,
        auth: JSON.parse(f['a']) as AuthenticationContextData,
        emailVerified: f['ev'] === '1',
        lastSeenAt: new Date(Number(f['ls'])).toISOString(),
        idleExpiresAt: new Date(Number(f['ie'])).toISOString(),
      };
    } catch {
      return null;
    }
  }
}
