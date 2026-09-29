/**
 * Session-store decorator that makes the revoke-all version check survive a
 * loss of Redis data.
 *
 * `user_session_version:{userId}` in Redis is the authoritative counter and
 * the only one read on the validation hot path. If it is missing (Redis
 * restarted without persistence, key evicted, fail-over to an empty replica),
 * the undecorated store returns null and validators used to SKIP the check,
 * so sessions revoked by a version bump became valid again.
 *
 * On a miss this decorator reads the durable copy (`users.session_version`),
 * seeds Redis with SET NX (never clobbering a concurrent writer) and returns
 * the seeded value. PostgreSQL is therefore touched only on a Redis miss.
 */
import type { ISessionStore } from '../../../ports/outbound/index.js';
import type { Session, SessionData } from '../../../domain/entities/session.js';

export type DurableSessionVersionLoader = (userId: string) => Promise<number | null>;

export class VersionRecoveringSessionStore implements ISessionStore {
  constructor(
    private readonly inner: ISessionStore,
    private readonly loadDurableVersion: DurableSessionVersionLoader,
  ) {}

  async getUserSessionVersion(userId: string): Promise<number | null> {
    const cached = await this.inner.getUserSessionVersion(userId);
    if (cached !== null) return cached;

    const durable = await this.loadDurableVersion(userId);
    if (durable === null) return null; // unknown user: nothing to recover
    await this.inner.seedUserSessionVersion(userId, durable);
    // Re-read: a concurrent increment may have won the SET NX race.
    return (await this.inner.getUserSessionVersion(userId)) ?? durable;
  }

  create(session: Session, ttlSeconds: number): Promise<void> { return this.inner.create(session, ttlSeconds); }
  findById(sessionId: string): Promise<Session | null> { return this.inner.findById(sessionId); }
  refresh(sessionId: string, newTtlSeconds: number): Promise<void> { return this.inner.refresh(sessionId, newTtlSeconds); }
  revoke(sessionId: string, userId: string): Promise<void> { return this.inner.revoke(sessionId, userId); }
  revokeAll(userId: string): Promise<number> { return this.inner.revokeAll(userId); }
  listByUserId(userId: string): Promise<SessionData[]> { return this.inner.listByUserId(userId); }
  addToUserSessionSet(userId: string, sessionId: string, ttlSeconds: number): Promise<void> { return this.inner.addToUserSessionSet(userId, sessionId, ttlSeconds); }
  seedUserSessionVersion(userId: string, version: number): Promise<void> { return this.inner.seedUserSessionVersion(userId, version); }
  incrementUserSessionVersion(userId: string): Promise<number> { return this.inner.incrementUserSessionVersion(userId); }
  rotate(oldSessionId: string | null, newSession: Session, ttlSeconds: number): Promise<void> { return this.inner.rotate(oldSessionId, newSession, ttlSeconds); }
  recordStepUp(sessionId: string): Promise<void> { return this.inner.recordStepUp(sessionId); }
  markEmailVerified(userId: string): Promise<void> { return this.inner.markEmailVerified(userId); }
}
