/**
 * Priority 5: session hardening — domain-level behavior.
 */
import { describe, test, expect } from 'bun:test';
import { Session } from '../../../src/domain/entities/session.js';

const baseParams = {
  userId: 'user-1',
  email: 'a@example.com',
  userAgent: 'test-agent',
  ipAddress: '203.0.113.1',
};

describe('Session (Priority 5: idle + absolute lifetimes)', () => {
  test('is not expired when freshly created', () => {
    const session = Session.create({ ...baseParams, ttlSeconds: 3600 });
    expect(session.isExpired()).toBe(false);
  });

  test('is expired once the idle (sliding) TTL elapses, even if absolute has not', () => {
    const session = Session.create({ ...baseParams, ttlSeconds: 3600, absoluteTtlSeconds: 365 * 24 * 60 * 60 });
    const past = new Session({
      ...session.toRedisData(),
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    expect(past.isExpired()).toBe(true);
  });

  test('is expired once the absolute lifetime elapses, even if idle has not', () => {
    const session = Session.create({ ...baseParams, ttlSeconds: 3600 });
    const past = new Session({
      ...session.toRedisData(),
      absoluteExpiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    expect(past.isExpired()).toBe(true);
  });

  test('isRevokedByVersion compares stamped version against the live counter', () => {
    const session = Session.create({ ...baseParams, ttlSeconds: 3600, sessionVersion: 2 });
    expect(session.isRevokedByVersion(2)).toBe(false);
    expect(session.isRevokedByVersion(3)).toBe(true);
  });

  test('withStepUp stamps lastStepUpAt without rotating the session ID', () => {
    const session = Session.create({ ...baseParams, ttlSeconds: 3600 });
    expect(session.lastStepUpAt).toBeNull();
    const steppedUp = session.withStepUp();
    expect(steppedUp.sessionId).toBe(session.sessionId);
    expect(steppedUp.lastStepUpAt).not.toBeNull();
  });
});
