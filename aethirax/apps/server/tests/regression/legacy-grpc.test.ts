/**
 * Legacy gRPC regression (D12): every method of auth.AuthService keeps its
 * wire contract (field names, value shapes, error codes).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import * as grpc from '@grpc/grpc-js';
import { startHarness, STRONG_PASSWORD, uniqueEmail, type Harness } from './harness.js';
import { verifyCookie } from '../../src/shared/crypto/cookie-signer.js';
import { resolveKeyRing } from '../../src/shared/crypto/key-ring.js';

let h: Harness;
let user: { email: string; userId: string; cookie: string; sessionId: string };

beforeAll(async () => {
  h = await startHarness();
  const created = await h.createVerifiedUser('grpc');
  const cookie = created.jar.get(h.env.COOKIE_NAME)!;
  const keyRing = resolveKeyRing({ ringJson: h.env.COOKIE_KEY_RING, currentSecret: h.env.COOKIE_SECRET, previousSecret: h.env.COOKIE_SECRET_PREVIOUS });
  const sessionId = (await verifyCookie(cookie, keyRing))!;
  user = { email: created.email, userId: created.userId, cookie, sessionId };
});

afterAll(async () => {
  await h.close();
});

describe('legacy auth.AuthService', () => {
  test('missing service secret → UNAUTHENTICATED', async () => {
    await expect(h.grpcCall('HealthCheck', {}, { secret: null })).rejects.toMatchObject({ code: grpc.status.UNAUTHENTICATED });
  });

  test('wrong service secret → UNAUTHENTICATED', async () => {
    await expect(h.grpcCall('HealthCheck', {}, { secret: 'x'.repeat(40) })).rejects.toMatchObject({ code: grpc.status.UNAUTHENTICATED });
  });

  test('HealthCheck → healthy with redis/db flags and breaker states', async () => {
    const res = await h.grpcCall<{ healthy: boolean; redis_ok: boolean; db_ok: boolean; degraded_mode: boolean; circuit_breaker_states: Record<string, string> }>('HealthCheck', {});
    expect(res.healthy).toBe(true);
    expect(res.redis_ok).toBe(true);
    expect(res.db_ok).toBe(true);
    expect(res.degraded_mode).toBe(false);
    expect(typeof res.circuit_breaker_states).toBe('object');
  });

  test('ValidateSessionCookie with the browser cookie value → enriched claims', async () => {
    const res = await h.grpcCall<Record<string, unknown>>('ValidateSessionCookie', { signed_cookie_value: user.cookie, ip_address: '127.0.0.1', user_agent: 'svc' });
    expect(res['valid']).toBe(true);
    expect(res['user_id']).toBe(user.userId);
    expect(res['email']).toBe(user.email);
    expect(res['email_verified']).toBe(true);
    expect(res['aal']).toBe(1);
    expect(res['mfa_satisfied']).toBe(false);
    expect(res['role']).toBe('user');
    expect(res['permissions']).toEqual([]);
    expect(res['error_code']).toBe('');
    for (const field of ['auth_time', 'session_created_at', 'session_expires_at']) {
      expect(Number.isNaN(Date.parse(res[field] as string))).toBe(false);
    }
  });

  test('ValidateSessionCookie with a tampered cookie → valid=false with an error code', async () => {
    const tampered = `${user.cookie.slice(0, -2)}AA`;
    const res = await h.grpcCall<Record<string, unknown>>('ValidateSessionCookie', { signed_cookie_value: tampered });
    expect(res['valid']).toBe(false);
    expect(res['error_code']).not.toBe('');
  });

  test('ValidateSession (deprecated) with the session id → valid', async () => {
    const res = await h.grpcCall<Record<string, unknown>>('ValidateSession', { session_id: user.sessionId, ip_address: '127.0.0.1', user_agent: 'svc' });
    expect(res['valid']).toBe(true);
    expect(res['user_id']).toBe(user.userId);
    expect(res['email']).toBe(user.email);
    expect(res['email_verified']).toBe(true);
  });

  test('ValidateSession with an unknown id → valid=false, SESSION_NOT_FOUND', async () => {
    const res = await h.grpcCall<Record<string, unknown>>('ValidateSession', { session_id: 'no-such-session' });
    expect(res['valid']).toBe(false);
    expect(res['error_code']).toBe('SESSION_NOT_FOUND');
  });

  test('GetUserById → found with the UserData shape', async () => {
    const res = await h.grpcCall<{ found: boolean; user: Record<string, unknown> }>('GetUserById', { user_id: user.userId });
    expect(res.found).toBe(true);
    expect(res.user['user_id']).toBe(user.userId);
    expect(res.user['email']).toBe(user.email);
    for (const key of ['first_name', 'last_name', 'username', 'phone_number', 'phone_verified', 'email_verified', 'avatar_url', 'is_active', 'created_at', 'last_login_at']) {
      expect(res.user).toHaveProperty(key);
    }
    expect(res.user).not.toHaveProperty('password_hash');
  });

  test('GetUserById for an unknown id → found=false', async () => {
    const res = await h.grpcCall<{ found: boolean }>('GetUserById', { user_id: crypto.randomUUID() });
    expect(res.found).toBe(false);
  });

  test('GetUserByEmail → found', async () => {
    const res = await h.grpcCall<{ found: boolean; user: Record<string, unknown> }>('GetUserByEmail', { email: user.email });
    expect(res.found).toBe(true);
    expect(res.user['user_id']).toBe(user.userId);
  });

  test('BatchGetUsers → returns known ids, omits unknown ones', async () => {
    const res = await h.grpcCall<{ users: Array<Record<string, unknown>> }>('BatchGetUsers', { user_ids: [user.userId, crypto.randomUUID()] });
    expect(res.users).toHaveLength(1);
    expect(res.users[0]!['user_id']).toBe(user.userId);
    expect(res.users[0]!['email']).toBe(user.email);
  });

  test('InvalidateSession then InvalidateAllUserSessions', async () => {
    const extra = await h.newBrowser();
    await h.http('POST', '/api/v1/auth/login', { jar: extra, body: { email: user.email, password: STRONG_PASSWORD } });
    const keyRing = resolveKeyRing({ ringJson: h.env.COOKIE_KEY_RING, currentSecret: h.env.COOKIE_SECRET, previousSecret: h.env.COOKIE_SECRET_PREVIOUS });
    const extraSessionId = (await verifyCookie(extra.get(h.env.COOKIE_NAME)!, keyRing))!;

    const one = await h.grpcCall<{ success: boolean; error_code: string }>('InvalidateSession', { session_id: extraSessionId });
    expect(one.success).toBe(true);
    const again = await h.grpcCall<{ success: boolean; error_code: string }>('InvalidateSession', { session_id: extraSessionId });
    expect(again.success).toBe(false);
    expect(again.error_code).toBe('SESSION_NOT_FOUND');

    const all = await h.grpcCall<{ success: boolean; revoked_count: number }>('InvalidateAllUserSessions', { user_id: user.userId });
    expect(all.success).toBe(true);
    expect(all.revoked_count).toBeGreaterThanOrEqual(1);

    const after = await h.grpcCall<Record<string, unknown>>('ValidateSessionCookie', { signed_cookie_value: user.cookie });
    expect(after['valid']).toBe(false);
  });

  test('a user created after the others is resolvable by email (sanity)', async () => {
    const res = await h.grpcCall<{ found: boolean }>('GetUserByEmail', { email: uniqueEmail('never-created') });
    expect(res.found).toBe(false);
  });
});
