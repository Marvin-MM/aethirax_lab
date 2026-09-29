/**
 * Legacy HTTP regression (D12): TOTP MFA + recovery codes, social login
 * callback flow, platform (RBAC) admin routes, Resend webhook.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, STRONG_PASSWORD, uniqueEmail, stubOAuthCode, type Harness, CookieJar } from './harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

type Envelope<T = Record<string, unknown>> = { success: boolean; data: T; error?: { code: string; message: string } };

describe('legacy TOTP MFA', () => {
  test('setup → activate → login requires MFA → /mfa/verify with a recovery code → session', async () => {
    const { jar, email } = await h.createVerifiedUser('mfa');

    const setup = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar });
    expect(setup.status).toBe(200);
    const { secret, otpauthUri } = (setup.body as Envelope<{ secret: string; otpauthUri: string }>).data;
    expect(otpauthUri.startsWith('otpauth://totp/')).toBe(true);

    const activate = await h.http('POST', '/api/v1/auth/mfa/totp/activate', { jar, body: { code: h.totpNow(secret) } });
    expect(activate.status).toBe(200);
    const recoveryCodes = (activate.body as Envelope<{ recoveryCodes: string[] }>).data.recoveryCodes;
    expect(recoveryCodes.length).toBe(10);

    const browser = await h.newBrowser();
    const mfaLogin = await h.http('POST', '/api/v1/auth/login', { jar: browser, body: { email, password: STRONG_PASSWORD } });
    expect(mfaLogin.status).toBe(200);
    const mfaBody = (mfaLogin.body as Envelope<{ mfaRequired: boolean; preAuthToken: string }>).data;
    expect(mfaBody.mfaRequired).toBe(true);
    expect(typeof mfaBody.preAuthToken).toBe('string');
    expect(browser.get(h.env.COOKIE_NAME)).toBeUndefined();

    const verify = await h.http('POST', '/api/v1/auth/mfa/verify', {
      jar: browser, body: { pre_auth_token: mfaBody.preAuthToken, code: recoveryCodes[0] },
    });
    expect(verify.status).toBe(200);
    expect((verify.body as Envelope<{ email: string }>).data.email).toBe(email);
    expect(browser.get(h.env.COOKIE_NAME)).toBeDefined();

    const regen = await h.http('POST', '/api/v1/auth/mfa/recovery-codes/regenerate', { jar });
    expect(regen.status).toBe(200);
    expect((regen.body as Envelope<{ recoveryCodes: string[] }>).data.recoveryCodes.length).toBe(10);

    const disable = await h.http('POST', '/api/v1/auth/mfa/disable', { jar });
    expect(disable.status).toBe(200);
  });

  test('/mfa/verify with an unknown pre-auth token is rejected (4xx)', async () => {
    const res = await h.http('POST', '/api/v1/auth/mfa/verify', {
      jar: await h.newBrowser(), body: { pre_auth_token: 'bogus', code: '123456' },
    });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.status).toBeLessThan(500);
  });
});

describe('legacy social login', () => {
  test('GET /oauth/:provider/authorize → 302 to the provider', async () => {
    const res = await h.http('GET', '/api/v1/auth/oauth/google/authorize');
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toContain('state=');
  });

  test('callback with an unknown state → 302 to the frontend with ?error=', async () => {
    const res = await h.http('GET', '/api/v1/auth/oauth/google/callback?code=x&state=unknown-state');
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toContain('error=');
  });

  test('unsupported provider callback → 302 with ?error=unsupported_provider', async () => {
    const res = await h.http('GET', '/api/v1/auth/oauth/myspace/callback?code=x&state=y');
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toContain('error=unsupported_provider');
  });

  test('new verified identity → account created, session cookie set, redirected with new_user=true', async () => {
    const authorize = await h.http('GET', '/api/v1/auth/oauth/github/authorize');
    const state = new URL(authorize.headers.get('location')!).searchParams.get('state')!;
    const email = uniqueEmail('social');
    const code = stubOAuthCode({
      providerUserId: crypto.randomUUID(), email, emailVerified: true, firstName: 'So', lastName: 'Cial', avatarUrl: null,
    });
    const jar = new CookieJar();
    const res = await h.http('GET', `/api/v1/auth/oauth/github/callback?code=${code}&state=${state}`, { jar });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toContain('new_user=true');
    expect(jar.get(h.env.COOKIE_NAME)).toBeDefined();

    // The state is one-time: replaying the callback fails.
    const replay = await h.http('GET', `/api/v1/auth/oauth/github/callback?code=${code}&state=${state}`);
    expect(replay.headers.get('location')).toContain('error=');
  });

  test('unverified provider email → no account, error redirect', async () => {
    const authorize = await h.http('GET', '/api/v1/auth/oauth/google/authorize');
    const state = new URL(authorize.headers.get('location')!).searchParams.get('state')!;
    const code = stubOAuthCode({
      providerUserId: crypto.randomUUID(), email: uniqueEmail('unverified'), emailVerified: false, firstName: 'U', lastName: 'V', avatarUrl: null,
    });
    const res = await h.http('GET', `/api/v1/auth/oauth/google/callback?code=${code}&state=${state}`);
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toContain('error=');
  });

  test('POST /oauth/:provider/link and /step-up → 200 with an authUrl', async () => {
    const { jar } = await h.createVerifiedUser('link');
    const link = await h.http('POST', '/api/v1/auth/oauth/google/link', { jar });
    expect(link.status).toBe(200);
    expect(typeof (link.body as Envelope<{ authUrl: string }>).data.authUrl).toBe('string');
    const stepUp = await h.http('POST', '/api/v1/auth/oauth/google/step-up', { jar });
    expect(stepUp.status).toBe(200);
  });
});

describe('legacy platform admin (RBAC)', () => {
  test('non-admin user → 403 on /api/v1/admin/users', async () => {
    const { jar } = await h.createVerifiedUser('notadmin');
    const res = await h.http('GET', '/api/v1/admin/users', { jar });
    expect(res.status).toBe(403);
  });

  test('superadmin can list users/roles/permissions/audit logs and manage roles', async () => {
    const { email, userId } = await h.createVerifiedUser('superadmin');
    const prisma = getPrismaClient();
    const superadmin = await prisma.role.findUniqueOrThrow({ where: { name: 'superadmin' } });
    await prisma.user.update({ where: { id: userId }, data: { role_id: superadmin.id } });
    await h.container.rbacService.seedAndReconcile();

    // Fresh login → fresh step-up for the mutating admin calls.
    const admin = await h.newBrowser();
    await h.http('POST', '/api/v1/auth/login', { jar: admin, body: { email, password: STRONG_PASSWORD } });

    for (const path of ['/api/v1/admin/users', '/api/v1/admin/roles', '/api/v1/admin/permissions', '/api/v1/admin/audit-logs']) {
      const res = await h.http('GET', path, { jar: admin });
      expect(res.status).toBe(200);
    }
    const one = await h.http('GET', `/api/v1/admin/users/${userId}`, { jar: admin });
    expect(one.status).toBe(200);

    const roleName = `reg-${crypto.randomUUID().slice(0, 8)}`;
    const created = await h.http('POST', '/api/v1/admin/roles', {
      jar: admin, body: { name: roleName, description: 'regression', permission_keys: ['platform.users.read'] },
    });
    expect(created.status).toBe(201);
    const roleId = (created.body as Envelope<{ id: string }>).data.id;

    const patched = await h.http('PATCH', `/api/v1/admin/roles/${roleId}`, { jar: admin, body: { description: 'updated' } });
    expect(patched.status).toBe(200);

    const target = await h.createVerifiedUser('roletarget');
    const assign = await h.http('POST', `/api/v1/admin/users/${target.userId}/role`, { jar: admin, body: { role_id: roleId } });
    expect(assign.status).toBe(200);
    const deactivate = await h.http('POST', `/api/v1/admin/users/${target.userId}/status`, { jar: admin, body: { is_active: false } });
    expect(deactivate.status).toBe(200);
    // A deactivated account's existing session no longer authenticates.
    const targetProfile = await h.http('GET', '/api/v1/auth/profile', { jar: target.jar });
    expect(targetProfile.status).toBe(401);

    const deleted = await h.http('DELETE', `/api/v1/admin/roles/${roleId}`, { jar: admin });
    expect(deleted.status).toBe(200);
  });
});

describe('legacy Resend webhook', () => {
  test('POST /api/v1/webhooks/resend without a configured secret → 503', async () => {
    if (h.env.RESEND_WEBHOOK_SECRET) return;
    const res = await h.http('POST', '/api/v1/webhooks/resend', { origin: null, body: {} });
    expect(res.status).toBe(503);
  });
});
