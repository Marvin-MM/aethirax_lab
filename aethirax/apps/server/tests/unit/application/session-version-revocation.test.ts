/**
 * Priority 5: cheap revoke-all via session_version.
 * Simulates the exact check session.middleware.ts performs: find the
 * session, then compare its stamped version against the live Redis
 * counter. Validation must read Redis only — note createSessionPlugin's
 * signature only ever receives an ISessionStore, never IUserRepository, so
 * there is no DB read available on this path even in principle.
 */
import { describe, test, expect } from 'bun:test';
import { Session } from '../../../src/domain/entities/session.js';
import { createMockSessionStore } from '../../helpers/mocks.js';

describe('Session version revocation (Priority 5)', () => {
  test('a session stamped with the current version validates successfully', async () => {
    const store = createMockSessionStore();
    const userId = 'user-1';
    const version = await store.getUserSessionVersion(userId); // null — cold start
    expect(version).toBeNull();

    const session = Session.create({
      userId,
      email: 'a@example.com',
      userAgent: 'ua',
      ipAddress: '203.0.113.1',
      ttlSeconds: 3600,
      sessionVersion: 0, // matches DB default when Redis has never seeded
    });
    await store.create(session, 3600);

    const found = await store.findById(session.sessionId);
    const currentVersion = await store.getUserSessionVersion(userId);
    expect(currentVersion === null || !found!.isRevokedByVersion(currentVersion)).toBe(true);
  });

  test('incrementing the version invalidates a previously-valid session in one write', async () => {
    const store = createMockSessionStore();
    const userId = 'user-1';
    await store.seedUserSessionVersion(userId, 0);

    const session = Session.create({
      userId,
      email: 'a@example.com',
      userAgent: 'ua',
      ipAddress: '203.0.113.1',
      ttlSeconds: 3600,
      sessionVersion: 0,
    });
    await store.create(session, 3600);

    // Before revoke-all: valid.
    let currentVersion = await store.getUserSessionVersion(userId);
    expect(session.isRevokedByVersion(currentVersion!)).toBe(false);

    // One write invalidates it — no per-session writes needed.
    await store.incrementUserSessionVersion(userId);

    currentVersion = await store.getUserSessionVersion(userId);
    expect(session.isRevokedByVersion(currentVersion!)).toBe(true);
  });

  test('seedUserSessionVersion never clobbers a value already set (NX semantics)', async () => {
    const store = createMockSessionStore();
    const userId = 'user-1';
    await store.incrementUserSessionVersion(userId); // version becomes 1
    await store.seedUserSessionVersion(userId, 99); // must not override

    const version = await store.getUserSessionVersion(userId);
    expect(version).toBe(1);
  });
});

describe('Session rotate/recordStepUp primitives (Priority 5)', () => {
  test('rotate creates the new session and retires the old one atomically', async () => {
    const store = createMockSessionStore();
    const userId = 'user-1';
    const oldSession = Session.create({ userId, email: 'a@example.com', userAgent: 'ua', ipAddress: '203.0.113.1', ttlSeconds: 3600 });
    await store.create(oldSession, 3600);
    await store.addToUserSessionSet(userId, oldSession.sessionId, 3600);

    const newSession = Session.create({ userId, email: 'a@example.com', userAgent: 'ua', ipAddress: '203.0.113.1', ttlSeconds: 3600 });
    await store.rotate(oldSession.sessionId, newSession, 3600);

    expect(await store.findById(oldSession.sessionId)).toBeNull();
    expect(await store.findById(newSession.sessionId)).not.toBeNull();
  });

  test('recordStepUp stamps lastStepUpAt on the existing session without changing its ID', async () => {
    const store = createMockSessionStore();
    const session = Session.create({ userId: 'user-1', email: 'a@example.com', userAgent: 'ua', ipAddress: '203.0.113.1', ttlSeconds: 3600 });
    await store.create(session, 3600);

    await store.recordStepUp(session.sessionId);
    const updated = await store.findById(session.sessionId);
    expect(updated?.sessionId).toBe(session.sessionId);
    expect(updated?.lastStepUpAt).not.toBeNull();
  });
});
