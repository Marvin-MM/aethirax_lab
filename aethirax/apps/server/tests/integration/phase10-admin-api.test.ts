/**
 * Phase 10 — Admin API v1 (§14.6): staff-only, admin-class AAL2 session in
 * its own cookie, CSRF + Origin on mutations, step-up for destructive
 * actions, every action audited with actor_type = admin.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import type { InteractionResponse } from '@aethirax/contracts';
import { startHarness, CookieJar, STRONG_PASSWORD, type Harness, type HttpResponse } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';

let h: Harness;
let admin: { jar: CookieJar; csrf: string; userId: string; recoveryCodes: string[] };
const ADMIN_COOKIE = '__Host-aethirax_admin';
const API = '/api/admin/v1';
type Json = Record<string, unknown>;

async function staffAdmin(prefix: string) {
  const { jar: legacy, email, userId } = await h.createVerifiedUser(prefix);
  await getPrismaClient().user.update({ where: { id: userId }, data: { is_staff_admin: true } });
  const setup = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar: legacy });
  const { secret } = (setup.body as { data: { secret: string } }).data;
  const activated = await h.http('POST', '/api/v1/auth/mfa/totp/activate', { jar: legacy, body: { code: h.totpNow(secret) } });
  const recoveryCodes = (activated.body as { data: { recoveryCodes: string[] } }).data.recoveryCodes;

  const jar = new CookieJar();
  const ix = (await h.internal('POST', '/internal/interaction/v1/interactions', { jar, body: { purpose: 'admin_sign_in' } })).body as InteractionResponse;
  const login = await h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/login/password`, { jar, body: { csrf_token: ix.csrf_token, email, password: STRONG_PASSWORD } });
  expect((login.body as InteractionResponse).step.type).toBe('show_mfa');
  const done = await h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/mfa`, { jar, body: { csrf_token: ix.csrf_token, method: 'recovery_code', code: recoveryCodes[0] } });
  expect((done.body as InteractionResponse).step).toMatchObject({ type: 'redirect' });
  expect(jar.get(ADMIN_COOKIE)).toBeDefined();
  expect(jar.get('__Host-aethirax_session')).toBeUndefined();
  const session = await h.http('GET', `${API}/session`, { jar, origin: null });
  expect(session.status).toBe(200);
  return { jar, csrf: (session.body as Json)['csrf_token'] as string, userId, email, recoveryCodes: recoveryCodes.slice(1) };
}

function call(method: string, path: string, opts: { body?: unknown; csrf?: string | null; origin?: string | null; jar?: CookieJar; headers?: Record<string, string> } = {}): Promise<HttpResponse> {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  const csrf = opts.csrf === undefined ? admin.csrf : opts.csrf;
  if (csrf) headers['x-csrf-token'] = csrf;
  return h.http(method, `${API}${path}`, {
    jar: opts.jar ?? admin.jar, body: opts.body, headers, csrf: false,
    origin: opts.origin === undefined ? h.env.PUBLIC_ORIGIN : opts.origin,
  });
}

async function ageStepUp(jar: CookieJar, ms: number) {
  const hash = createHash('sha256').update(jar.get(ADMIN_COOKIE)!).digest('hex');
  const auth = JSON.parse((await h.redis.hget(`sess:${hash}`, 'a'))!) as Json;
  auth['lastStepUpAt'] = new Date(Date.now() - ms).toISOString();
  await h.redis.hset(`sess:${hash}`, 'a', JSON.stringify(auth));
}

beforeAll(async () => {
  h = await startHarness();
  admin = await staffAdmin('admin-main');
});

afterAll(async () => {
  await h.close();
});

describe('access control (§14.6)', () => {
  test('no admin session → 401; an ordinary SSO session is not an admin session', async () => {
    expect((await h.http('GET', `${API}/clients`, { origin: null })).status).toBe(401);
    const { email } = await h.createVerifiedUser('admin-nope');
    const jar = new CookieJar();
    const ix = (await h.internal('POST', '/internal/interaction/v1/interactions', { jar, body: {} })).body as InteractionResponse;
    await h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/login/password`, { jar, body: { csrf_token: ix.csrf_token, email, password: STRONG_PASSWORD } });
    expect((await h.http('GET', `${API}/clients`, { jar, origin: null })).status).toBe(401);
  });

  test('a non-staff user cannot complete an admin sign-in', async () => {
    const { email } = await h.createVerifiedUser('admin-nonstaff');
    const jar = new CookieJar();
    const ix = (await h.internal('POST', '/internal/interaction/v1/interactions', { jar, body: { purpose: 'admin_sign_in' } })).body as InteractionResponse;
    const res = await h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/login/password`, { jar, body: { csrf_token: ix.csrf_token, email, password: STRONG_PASSWORD } });
    // AAL2 is required for admin sign-in and the account has no second factor.
    expect(res.status).toBe(403);
    expect(jar.get(ADMIN_COOKIE)).toBeUndefined();
  });

  test('a staff flag revoked mid-session loses access immediately', async () => {
    const other = await staffAdmin('admin-revoked');
    expect((await h.http('GET', `${API}/kill-switches`, { jar: other.jar, origin: null })).status).toBe(200);
    await getPrismaClient().user.update({ where: { id: other.userId }, data: { is_staff_admin: false } });
    expect((await h.http('GET', `${API}/kill-switches`, { jar: other.jar, origin: null })).status).toBe(403);
  });

  test('mutations require the session-bound CSRF token and the exact Aethirax Origin', async () => {
    expect((await call('POST', '/signing-keys/stage', { csrf: null })).status).toBe(403);
    expect((await call('POST', '/signing-keys/stage', { csrf: 'x'.repeat(40) })).status).toBe(403);
    expect((await call('POST', '/signing-keys/stage', { origin: 'https://evil.example.test' })).status).toBe(403);
  });
});

describe('capabilities (§14.6)', () => {
  test('client registry: create (secret once), update, rotate (step-up), disable', async () => {
    const created = await call('POST', '/clients', { body: { name: 'Admin Made', type: 'confidential_web', redirect_uris: ['https://made.example.test/cb'] } });
    expect(created.status).toBe(200);
    const clientId = ((created.body as Json)['client'] as Json)['client_id'] as string;
    expect(String((created.body as Json)['client_secret'])).toHaveLength(43);
    expect(JSON.stringify((await call('GET', `/clients/${clientId}`)).body)).not.toContain(String((created.body as Json)['client_secret']));

    const updated = await call('PATCH', `/clients/${clientId}`, { body: { return_urls: ['https://made.example.test/settings'], branding: { display_name: 'Made' } } });
    expect((updated.body as Json)['return_urls']).toEqual(['https://made.example.test/settings']);
    expect((await call('PATCH', `/clients/${clientId}`, { body: { redirect_uris: ['http://insecure.example.test/cb'] } })).status).toBe(400);

    await ageStepUp(admin.jar, 60 * 60 * 1000);
    const stale = await call('POST', `/clients/${clientId}/secrets/rotate`);
    expect(stale.status).toBe(403);
    expect((stale.body as { error: { code: string } }).error.code).toBe('STEP_UP_REQUIRED');
    const stepUp = await call('POST', '/step-up', { body: { password: STRONG_PASSWORD, code: admin.recoveryCodes.shift() } });
    expect(stepUp.status).toBe(200);
    const rotated = await call('POST', `/clients/${clientId}/secrets/rotate`);
    expect(rotated.status).toBe(200);
    const client = await h.container.oidc.clients.findByClientId(clientId);
    expect(await h.container.oidc.clients.activeSecrets(client!.id, new Date())).toHaveLength(2);

    expect(((await call('POST', `/clients/${clientId}/disable`)).body as Json)['status']).toBe('disabled');
  });

  test('Idempotency-Key on admin mutations', async () => {
    const key = { 'idempotency-key': `admin-${crypto.randomUUID()}` };
    const body = { name: 'Idem Client', type: 'native', redirect_uris: ['http://127.0.0.1/cb'] };
    const a = await call('POST', '/clients', { body, headers: key });
    const b = await call('POST', '/clients', { body, headers: key });
    expect(b.body).toEqual(a.body);
    expect((await call('POST', '/clients', { body: { ...body, name: 'Different' }, headers: key })).status).toBe(409);
  });

  test('signing keys, kill switches, audit chain, dead letters', async () => {
    const keys = await call('GET', '/signing-keys');
    expect(((keys.body as Json)['keys'] as Json[]).some((k) => k['status'] === 'active')).toBe(true);
    expect(JSON.stringify(keys.body)).not.toMatch(/private|"d"/);
    const ks = await call('PUT', '/kill-switches/signup', { body: { engaged: true, reason: 'admin drill' } });
    expect((ks.body as Json)['engaged']).toBe(true);
    await call('PUT', '/kill-switches/signup', { body: { engaged: false, reason: 'drill over' } });
    expect(((await call('POST', '/audit/verify-chain')).body as Json)['ok']).toBe(true);
    expect((await call('GET', '/outbox/dead-letters')).status).toBe(200);
  });

  test('user support: read-only lookup, sessions, revoke all', async () => {
    const { email, userId } = await h.createVerifiedUser('admin-support');
    const view = (await call('GET', `/users?email=${encodeURIComponent(email)}`)).body as Json;
    expect(view).toMatchObject({ id: userId, email });
    expect(JSON.stringify(view)).not.toMatch(/password|hash|secret/i);
    expect(((await call('GET', `/users/${userId}/sessions`)).body as Json)['sessions']).toHaveLength(1);
    const revoked = await call('POST', `/users/${userId}/sessions/revoke-all`);
    expect((revoked.body as Json)['revoked_sessions']).toBe(1);
  });

  test('support-channel recovery: approval needs a verification note and the waiting period', async () => {
    const { email, userId } = await h.createVerifiedUser('admin-recovery');
    const jar = new CookieJar();
    const ix = (await h.internal('POST', '/internal/interaction/v1/interactions', { jar, body: { purpose: 'recovery' } })).body as InteractionResponse;
    await h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/recovery/email`, { jar, body: { csrf_token: ix.csrf_token, email } });
    await h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/recovery/verify`, { jar, body: { csrf_token: ix.csrf_token, code: await h.latestEmailOtp(email, 'verification_otp') } });
    const request = (await getPrismaClient().accountRecoveryRequest.findFirst({ where: { user_id: userId } }))!;
    expect(request.channel).toBe('support');

    expect((await call('POST', `/recovery-requests/${request.id}/approve`, { body: { verification_note: 'too short' } })).status).toBe(400);
    const early = await call('POST', `/recovery-requests/${request.id}/approve`, { body: { verification_note: 'Video call; government ID matched the account name.' } });
    expect(early.status).toBe(409);
    await getPrismaClient().accountRecoveryRequest.update({ where: { id: request.id }, data: { available_at: new Date(Date.now() - 1000) } });
    const ok = await call('POST', `/recovery-requests/${request.id}/approve`, { body: { verification_note: 'Video call; government ID matched the account name.' } });
    expect(ok.status).toBe(200);
    expect((await getPrismaClient().accountRecoveryRequest.findUnique({ where: { id: request.id } }))!.status).toBe('ready');
  });

  test('every admin action is audited with actor_type = admin', async () => {
    await Bun.sleep(100);
    const rows = await getPrismaClient().auditLog.findMany({ where: { user_id: admin.userId, event_type: 'admin_action' } });
    expect(rows.length).toBeGreaterThan(5);
    expect(rows.every((r) => r.actor_type === 'admin')).toBe(true);
  });
});
