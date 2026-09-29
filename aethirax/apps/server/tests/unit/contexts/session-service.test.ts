/**
 * SessionService (§7): secret/handle separation, class lifetimes, revoke-all
 * version, rotation, step-up, transition of pre-remediation records.
 */
import { describe, expect, test } from 'bun:test';
import { createTestSessionService } from '../../helpers/in-memory-session-store.js';
import { hashSessionSecret } from '../../../src/contexts/session/application/session.service.js';
import { ACR_AAL1, ACR_AAL2 } from '../../../src/contexts/credential/domain/assurance.js';
import { DEFAULT_SESSION_CLASS_POLICY } from '../../../src/contexts/session/domain/session-class.js';

const user = { id: 'user-1', email: 'ada@example.com', emailVerified: true };
const base = { user, authEvents: [{ method: 'password' as const }], ipAddress: '203.0.113.7', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15' };

describe('secret vs public handle (§7.1)', () => {
  test('storage is keyed by SHA-256(secret); the secret itself is never stored', async () => {
    const sessions = createTestSessionService();
    const { secret, session } = await sessions.issue({ ...base, sessionClass: 'standard' });
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(sessions.memory.sessions.has(hashSessionSecret(secret))).toBe(true);
    expect(JSON.stringify([...sessions.memory.sessions.entries()])).not.toContain(secret);
    expect(session.handle.startsWith('ses_')).toBe(true);
    expect(session.handle).not.toContain(secret);
  });

  test('the public handle can never be used to authenticate', async () => {
    const sessions = createTestSessionService();
    const { session } = await sessions.issue({ ...base, sessionClass: 'standard' });
    expect((await sessions.validate(session.handle)).valid).toBe(false);
  });

  test('records device info and masks nothing internally (masking happens at the edge)', async () => {
    const sessions = createTestSessionService();
    const { session } = await sessions.issue({ ...base, sessionClass: 'standard' });
    expect(session.state.core.device.label).toBe('Safari on Mac OS');
    expect(session.state.core.ipAddress).toBe('203.0.113.7');
  });
});

describe('session classes (§7.2)', () => {
  for (const sessionClass of ['standard', 'remembered', 'admin'] as const) {
    const { idleSeconds, absoluteSeconds } = DEFAULT_SESSION_CLASS_POLICY[sessionClass];

    test(`${sessionClass}: valid within the idle window, expired after it`, async () => {
      const sessions = createTestSessionService();
      const t0 = new Date('2026-01-01T00:00:00Z');
      const { secret } = await sessions.issue({ ...base, sessionClass, now: t0 });
      expect((await sessions.validate(secret, new Date(t0.getTime() + (idleSeconds - 1) * 1000))).valid).toBe(true);
      const fresh = createTestSessionService();
      const issued = await fresh.issue({ ...base, sessionClass, now: t0 });
      expect((await fresh.validate(issued.secret, new Date(t0.getTime() + (idleSeconds + 1) * 1000))).valid).toBe(false);
    });

    test(`${sessionClass}: activity cannot extend past the absolute lifetime`, async () => {
      const sessions = createTestSessionService();
      const t0 = new Date('2026-01-01T00:00:00Z');
      const { secret } = await sessions.issue({ ...base, sessionClass, now: t0 });
      // Keep the session alive with activity every half idle window…
      let t = t0.getTime();
      const step = Math.floor(idleSeconds / 2) * 1000;
      while (t + step < t0.getTime() + absoluteSeconds * 1000) {
        t += step;
        expect((await sessions.validate(secret, new Date(t))).valid).toBe(true);
      }
      // …but never beyond the absolute cap.
      expect((await sessions.validate(secret, new Date(t0.getTime() + absoluteSeconds * 1000 + 1000))).valid).toBe(false);
    });
  }
});

describe('revoke-all version (§5)', () => {
  test('revokeAll invalidates every session in one version bump, including ones missed by the index', async () => {
    const sessions = createTestSessionService();
    const a = await sessions.issue({ ...base, sessionClass: 'standard' });
    const b = await sessions.issue({ ...base, sessionClass: 'remembered' });
    // Simulate a session the index "missed": remove the handle from the index only.
    sessions.memory.handles.delete(b.session.handle);
    const { newVersion } = await sessions.revokeAll(user.id, 'logout_all');
    expect(newVersion).toBe(1);
    expect((await sessions.validate(a.secret)).valid).toBe(false);
    expect((await sessions.validate(b.secret)).valid).toBe(false);
  });

  test('a Redis miss re-seeds the counter from the durable DB copy', async () => {
    const sessions = createTestSessionService({ durableVersions: new Map([[user.id, 4]]) });
    expect(await sessions.currentVersion(user.id)).toBe(4);
    const { session } = await sessions.issue({ ...base, sessionClass: 'standard' });
    expect(session.sessionVersion).toBe(4);
  });
});

describe('rotation', () => {
  test('issuing with replaceSecret ends the browser\'s previous session', async () => {
    const sessions = createTestSessionService();
    const first = await sessions.issue({ ...base, sessionClass: 'standard' });
    const second = await sessions.issue({ ...base, sessionClass: 'standard', replaceSecret: first.secret });
    expect((await sessions.validate(first.secret)).valid).toBe(false);
    expect((await sessions.validate(second.secret)).valid).toBe(true);
  });

  test('rotateAfterSensitiveChange ends all sessions and keeps class + factor evidence for the caller', async () => {
    const sessions = createTestSessionService();
    const current = await sessions.issue({ ...base, sessionClass: 'remembered', authEvents: [{ method: 'password' }, { method: 'totp' }] });
    const other = await sessions.issue({ ...base, sessionClass: 'standard' });
    const rotated = await sessions.rotateAfterSensitiveChange({
      user, currentHandle: current.session.handle, reverifiedEvents: [{ method: 'password' }],
      ipAddress: base.ipAddress, userAgent: base.userAgent, reason: 'credential_change',
    });
    expect((await sessions.validate(current.secret)).valid).toBe(false);
    expect((await sessions.validate(other.secret)).valid).toBe(false);
    const fresh = await sessions.validate(rotated.secret);
    expect(fresh.valid).toBe(true);
    if (fresh.valid) {
      expect(fresh.session.sessionClass).toBe('remembered');
      expect(fresh.session.authentication.acr).toBe(ACR_AAL2);
    }
  });
});

describe('step-up', () => {
  test('adds factor evidence to the current session (AAL1 → AAL2) without changing the handle', async () => {
    const sessions = createTestSessionService();
    const { secret, session } = await sessions.issue({ ...base, sessionClass: 'standard' });
    expect(session.authentication.acr).toBe(ACR_AAL1);
    const stepped = await sessions.stepUp(secret, [{ method: 'totp' }]);
    expect(stepped?.handle).toBe(session.handle);
    const after = await sessions.validate(secret);
    expect(after.valid && after.session.authentication.acr).toBe(ACR_AAL2);
  });
});

describe('transition: pre-remediation session records (§7.1)', () => {
  test('a legacy record keyed by the raw id keeps working and is migrated on first use', async () => {
    const sessions = createTestSessionService();
    const legacyId = 'A'.repeat(43);
    const now = Date.now();
    sessions.memory.legacy.set(legacyId, {
      sessionId: legacyId, userId: user.id, email: user.email, emailVerified: true,
      userAgent: 'ua', ipAddress: '203.0.113.9',
      createdAt: new Date(now - 60_000).toISOString(), lastSeenAt: new Date(now - 60_000).toISOString(),
      expiresAt: new Date(now + 3_600_000).toISOString(), absoluteExpiresAt: new Date(now + 86_400_000).toISOString(),
      sessionVersion: 0, aal: 1, authTime: new Date(now - 60_000).toISOString(), lastStepUpAt: null,
    });

    const first = await sessions.validate(legacyId);
    expect(first.valid).toBe(true);
    expect(sessions.memory.legacy.has(legacyId)).toBe(false); // legacy key consumed
    expect(sessions.memory.sessions.has(hashSessionSecret(legacyId))).toBe(true); // re-keyed by hash
    expect(first.valid && first.session.handle.startsWith('ses_')).toBe(true);
    // Subsequent validations use the migrated record.
    expect((await sessions.validate(legacyId)).valid).toBe(true);
  });

  test('migration can be switched off after the transition window', async () => {
    const sessions = createTestSessionService({ migrateLegacyRecords: false });
    const legacyId = 'B'.repeat(43);
    sessions.memory.legacy.set(legacyId, {
      sessionId: legacyId, userId: user.id, email: user.email, createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    });
    expect((await sessions.validate(legacyId)).valid).toBe(false);
  });
});
