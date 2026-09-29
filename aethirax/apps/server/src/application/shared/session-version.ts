/**
 * Priority 5: resolves the session_version a new session should be stamped
 * with. Redis is authoritative; the DB column is consulted only to seed a
 * cold Redis instance (SET NX — never clobbers a concurrent writer).
 */
import type { ISessionStore } from '../../ports/outbound/index.js';

export async function resolveSessionVersion(
  sessionStore: ISessionStore,
  userId: string,
  dbSessionVersion: number,
): Promise<number> {
  const redisVersion = await sessionStore.getUserSessionVersion(userId);
  if (redisVersion !== null) return redisVersion;

  await sessionStore.seedUserSessionVersion(userId, dbSessionVersion);
  return dbSessionVersion;
}
