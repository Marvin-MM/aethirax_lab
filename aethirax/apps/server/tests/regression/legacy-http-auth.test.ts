/**
 * Legacy HTTP regression (D12): session, signup/login, CSRF/Origin, logout,
 * health. Pins the observable contract existing consumers rely on: status
 * codes, envelope shape, error codes and cookie behaviour.
 *
 * Intentional, security-driven contract changes are documented in
 * docs/remediation/gap-report.md and asserted by the phase tests instead.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, STRONG_PASSWORD, uniqueEmail, type Harness, CookieJar } from './harness.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

type Envelope<T = Record<string, unknown>> = { success: boolean; data: T; error?: { code: string; message: string } };

describe('legacy health endpoints', () => {
  test('GET /health/live → 200', async () => {
    const res = await h.http('GET', '/health/live');
    expect(res.status).toBe(200);
  });

  test('GET /health/ready → 200 with status=ready', async () => {
    const res = await h.http('GET', '/health/ready');
    expect(res.status).toBe(200);
    expect((res.body as { status: string }).status).toBe('ready');
  });

  test('GET /health/status without the service secret → 401', async () => {
    const res = await h.http('GET', '/health/status');
    expect(res.status).toBe(401);
  });

  test('GET /health/status with the service secret → 200', async () => {
    const res = await h.http('GET', '/health/status', { headers: { 'x-service-secret': h.env.SERVICE_SECRET } });
    expect(res.status).toBe(200);
  });
});

describe('legacy CSRF + Origin enforcement', () => {
  test('GET /api/v1/auth/csrf returns a token and sets the CSRF cookie', async () => {
    const jar = new CookieJar();
    const res = await h.http('GET', '/api/v1/auth/csrf', { jar });
    expect(res.status).toBe(200);
    const body = res.body as Envelope<{ csrfToken: string }>;
    expect(body.success).toBe(true);
    expect(typeof body.data.csrfToken).toBe('string');
    expect(jar.csrfToken()).toBe(body.data.csrfToken);
  });

  test('mutation without a CSRF token → 403 CSRF_TOKEN_INVALID', async () => {
    const jar = await h.newBrowser();
    const res = await h.http('POST', '/api/v1/auth/login', {
      jar, csrf: false, body: { email: uniqueEmail('csrf'), password: STRONG_PASSWORD },
    });
    expect(res.status).toBe(403);
    expect((res.body as Envelope).error?.code).toBe('CSRF_TOKEN_INVALID');
  });

  test('mutation from a non-allowlisted Origin → 403 ORIGIN_NOT_ALLOWED', async () => {
    const jar = await h.newBrowser();
    const res = await h.http('POST', '/api/v1/auth/login', {
      jar, origin: 'https://evil.example', body: { email: uniqueEmail('origin'), password: STRONG_PASSWORD },
    });
    expect(res.status).toBe(403);
    expect((res.body as Envelope).error?.code).toBe('ORIGIN_NOT_ALLOWED');
  });
});

describe('legacy signup / login / session', () => {
  let email: string;
  let jar: CookieJar;

  test('POST /api/v1/auth/signup → 201 with the public user and a session cookie', async () => {
    jar = await h.newBrowser();
    email = uniqueEmail('signup');
    const res = await h.http('POST', '/api/v1/auth/signup', {
      jar, body: { email, password: STRONG_PASSWORD, first_name: 'Ada', last_name: 'Lovelace' },
    });
    expect(res.status).toBe(201);
    const body = res.body as Envelope<{ user: Record<string, unknown> }>;
    expect(body.success).toBe(true);
    expect(body.data.user['email']).toBe(email);
    expect(body.data.user['emailVerified']).toBe(false);
    expect(body.data.user).not.toHaveProperty('passwordHash');
    expect(jar.get(h.env.COOKIE_NAME)).toBeDefined();
  });

  test('signup with an invalid body → 400 VALIDATION_ERROR', async () => {
    const fresh = await h.newBrowser();
    const res = await h.http('POST', '/api/v1/auth/signup', { jar: fresh, body: { email: 'not-an-email' } });
    expect(res.status).toBe(400);
    expect((res.body as Envelope).error?.code).toBe('VALIDATION_ERROR');
  });

  test('GET /api/v1/auth/profile with the session → 200 profile', async () => {
    const res = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect(res.status).toBe(200);
    const body = res.body as Envelope;
    expect(body.data['email']).toBe(email);
  });

  test('GET /api/v1/auth/profile without a session → 401 UNAUTHORIZED', async () => {
    const res = await h.http('GET', '/api/v1/auth/profile', { jar: new CookieJar() });
    expect(res.status).toBe(401);
    expect((res.body as Envelope).error?.code).toBe('UNAUTHORIZED');
  });

  test('POST /api/v1/auth/login with correct credentials → 200 mfaRequired=false + session', async () => {
    const fresh = await h.newBrowser();
    const res = await h.http('POST', '/api/v1/auth/login', { jar: fresh, body: { email, password: STRONG_PASSWORD } });
    expect(res.status).toBe(200);
    const body = res.body as Envelope<{ mfaRequired: boolean; user: Record<string, unknown> }>;
    expect(body.data.mfaRequired).toBe(false);
    expect(body.data.user['email']).toBe(email);
    expect(fresh.get(h.env.COOKIE_NAME)).toBeDefined();
  });

  test('wrong password and unknown account produce the same generic 401', async () => {
    const a = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email, password: 'definitely the wrong password' } });
    const b = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email: uniqueEmail('nobody'), password: STRONG_PASSWORD } });
    expect(a.status).toBe(401);
    expect(b.status).toBe(401);
    expect((a.body as Envelope).error).toEqual((b.body as Envelope).error!);
    expect((a.body as Envelope).error?.code).toBe('INVALID_CREDENTIALS');
  });

  test('POST /api/v1/auth/refresh → 200', async () => {
    const res = await h.http('POST', '/api/v1/auth/refresh', { jar });
    expect(res.status).toBe(200);
  });

  test('GET /sessions lists sessions and DELETE /sessions/:sessionId revokes one', async () => {
    const other = await h.newBrowser();
    await h.http('POST', '/api/v1/auth/login', { jar: other, body: { email, password: STRONG_PASSWORD } });

    const list = await h.http('GET', '/api/v1/auth/sessions', { jar });
    expect(list.status).toBe(200);
    const sessions = (list.body as Envelope<Array<{ sessionId: string; isCurrent: boolean }>>).data;
    expect(sessions.length).toBeGreaterThanOrEqual(2);
    expect(sessions.filter((s) => s.isCurrent)).toHaveLength(1);

    const target = sessions.find((s) => !s.isCurrent)!;
    const del = await h.http('DELETE', `/api/v1/auth/sessions/${encodeURIComponent(target.sessionId)}`, { jar });
    expect(del.status).toBe(200);

    const after = await h.http('GET', '/api/v1/auth/sessions', { jar });
    const ids = (after.body as Envelope<Array<{ sessionId: string }>>).data.map((s) => s.sessionId);
    expect(ids).not.toContain(target.sessionId);
  });

  test('POST /api/v1/auth/logout → 200 and clears the session cookie', async () => {
    const res = await h.http('POST', '/api/v1/auth/logout', { jar });
    expect(res.status).toBe(200);
    expect(jar.get(h.env.COOKIE_NAME)).toBeUndefined();
    const profile = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect(profile.status).toBe(401);
  });
});

describe('legacy step-up, logout-all and 404', () => {
  test('POST /step-up with the password → 200, then /logout-all → 200 with revokedCount', async () => {
    const { jar, email } = await h.createVerifiedUser('logoutall');
    const second = await h.newBrowser();
    await h.http('POST', '/api/v1/auth/login', { jar: second, body: { email, password: STRONG_PASSWORD } });

    const stepUp = await h.http('POST', '/api/v1/auth/step-up', { jar, body: { password: STRONG_PASSWORD } });
    expect(stepUp.status).toBe(200);

    const res = await h.http('POST', '/api/v1/auth/logout-all', { jar });
    expect(res.status).toBe(200);
    expect((res.body as Envelope<{ revokedCount: number }>).data.revokedCount).toBeGreaterThanOrEqual(2);
    const secondProfile = await h.http('GET', '/api/v1/auth/profile', { jar: second });
    expect(secondProfile.status).toBe(401);
  });

  test('unknown route → 404 NOT_FOUND envelope', async () => {
    const res = await h.http('GET', '/api/v1/does-not-exist');
    expect(res.status).toBe(404);
    expect((res.body as Envelope).error?.code).toBe('NOT_FOUND');
  });
});
