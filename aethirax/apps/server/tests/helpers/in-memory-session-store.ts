/**
 * In-memory ISsoSessionStore for unit tests. Mirrors the Redis store's
 * semantics (hashed-secret keys, handle index, per-user index, version
 * counter, legacy-record takeover) closely enough to exercise the real
 * SessionService logic.
 */
import type { AuthenticationContextData } from '../../src/contexts/credential/domain/authentication-context.js';
import type { SsoSessionState } from '../../src/contexts/session/domain/sso-session.js';
import type { ISsoSessionStore, LegacySessionRecord } from '../../src/contexts/session/ports/sso-session-store.port.js';
import { SessionService } from '../../src/contexts/session/application/session.service.js';
import { DEFAULT_SESSION_CLASS_POLICY } from '../../src/contexts/session/domain/session-class.js';
import { UaParserDeviceParser } from '../../src/contexts/session/adapters/device-parser.js';
import { noGeoIp } from '../../src/contexts/session/adapters/geoip.js';

export class InMemorySsoSessionStore implements ISsoSessionStore {
  readonly sessions = new Map<string, SsoSessionState>();
  readonly handles = new Map<string, string>();
  readonly versions = new Map<string, number>();
  readonly legacy = new Map<string, LegacySessionRecord>();

  async create(secretHash: string, state: SsoSessionState): Promise<void> {
    this.sessions.set(secretHash, structuredClone(state));
    this.handles.set(state.core.handle, secretHash);
  }

  async getBySecretHash(secretHash: string): Promise<SsoSessionState | null> {
    const state = this.sessions.get(secretHash);
    return state ? structuredClone(state) : null;
  }

  async getByHandle(handle: string): Promise<{ secretHash: string; state: SsoSessionState } | null> {
    const secretHash = this.handles.get(handle);
    const state = secretHash ? this.sessions.get(secretHash) : undefined;
    return secretHash && state ? { secretHash, state: structuredClone(state) } : null;
  }

  async touch(secretHash: string, nowMs: number, minIntervalMs: number): Promise<boolean> {
    const state = this.sessions.get(secretHash);
    if (!state) return false;
    const abs = Date.parse(state.core.absoluteExpiresAt);
    if (nowMs >= abs) return false;
    if (nowMs - Date.parse(state.lastSeenAt) < minIntervalMs) return true;
    state.lastSeenAt = new Date(nowMs).toISOString();
    state.idleExpiresAt = new Date(Math.min(nowMs + state.core.idleSeconds * 1000, abs)).toISOString();
    return true;
  }

  async setAuthContext(secretHash: string, auth: AuthenticationContextData): Promise<void> {
    const state = this.sessions.get(secretHash);
    if (state) state.auth = structuredClone(auth);
  }

  async rekey(oldSecretHash: string, newSecretHash: string): Promise<boolean> {
    const state = this.sessions.get(oldSecretHash);
    if (!state) return false;
    this.sessions.delete(oldSecretHash);
    this.sessions.set(newSecretHash, state);
    this.handles.set(state.core.handle, newSecretHash);
    return true;
  }

  async revoke(handle: string): Promise<string | null> {
    const secretHash = this.handles.get(handle);
    if (!secretHash) return null;
    const state = this.sessions.get(secretHash);
    this.sessions.delete(secretHash);
    this.handles.delete(handle);
    return state?.core.userId ?? null;
  }

  async revokeAllForUser(userId: string, exceptHandle?: string): Promise<string[]> {
    const revoked: string[] = [];
    for (const [hash, state] of this.sessions) {
      if (state.core.userId === userId && state.core.handle !== exceptHandle) {
        this.sessions.delete(hash);
        this.handles.delete(state.core.handle);
        revoked.push(state.core.handle);
      }
    }
    return revoked;
  }

  async listForUser(userId: string): Promise<SsoSessionState[]> {
    return [...this.sessions.values()].filter((s) => s.core.userId === userId).map((s) => structuredClone(s));
  }

  async markEmailVerified(userId: string): Promise<void> {
    for (const state of this.sessions.values()) if (state.core.userId === userId) state.emailVerified = true;
  }

  async getUserVersion(userId: string): Promise<number | null> {
    return this.versions.get(userId) ?? null;
  }

  async seedUserVersion(userId: string, version: number): Promise<void> {
    if (!this.versions.has(userId)) this.versions.set(userId, version);
  }

  async incrementUserVersion(userId: string): Promise<number> {
    const next = (this.versions.get(userId) ?? 0) + 1;
    this.versions.set(userId, next);
    return next;
  }

  async takeLegacyRecord(legacySessionId: string): Promise<LegacySessionRecord | null> {
    const record = this.legacy.get(legacySessionId) ?? null;
    this.legacy.delete(legacySessionId);
    return record;
  }
}

/** A real SessionService over the in-memory store. */
export function createTestSessionService(options: { durableVersions?: Map<string, number>; migrateLegacyRecords?: boolean } = {}): SessionService & { memory: InMemorySsoSessionStore } {
  const store = new InMemorySsoSessionStore();
  const service = new SessionService(store, DEFAULT_SESSION_CLASS_POLICY, {
    loadDurableVersion: async (userId) => options.durableVersions?.get(userId) ?? 0,
    device: new UaParserDeviceParser(),
    geo: noGeoIp,
    migrateLegacyRecords: options.migrateLegacyRecords ?? true,
    touchIntervalMs: 0,
  });
  return Object.assign(service, { memory: store });
}
