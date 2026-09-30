/**
 * Phase 5 — passkeys (§9.4), with a software authenticator driving the real
 * `@simplewebauthn/server` verification, through the Interaction API, the
 * account portal and the OIDC endpoints.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { createHash, randomBytes } from 'node:crypto';
import { decodeJwt } from 'jose';
import type { InteractionResponse } from '@aethirax/contracts';
import { startHarness, CookieJar, STRONG_PASSWORD, type Harness, type HttpResponse } from '../regression/harness.js';
import { SoftAuthenticator } from '../helpers/soft-authenticator.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import type { OAuthClient } from '../../src/contexts/oidc/domain/client.js';

let h: Harness;
let origin: string;
let rpId: string;
let client: { client: OAuthClient; secret: string };

const SESSION_COOKIE = '__Host-aethirax_session';
const IX = '/internal/interaction/v1/interactions';
const ACCOUNT = '/internal/interaction/v1/account';
const REDIRECT = 'https://passkeys.example.test/callback';

beforeAll(async () => {
  h = await startHarness();
  origin = h.env.PUBLIC_ORIGIN;
  rpId = new URL(origin).hostname;
  const reg = await h.container.oidc.registration.register({ name: 'Passkey RP', type: 'confidential_web', redirectUris: [REDIRECT] });
  client = { client: reg.client, secret: reg.clientSecret! };
});

afterAll(async () => {
  await h.close();
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
type Json = Record<string, unknown>;

async function startInteraction(jar: CookieJar): Promise<InteractionResponse> {
  const res = await h.internal('POST', IX, { jar, body: {} });
  expect(res.status).toBe(200);
  return res.body as InteractionResponse;
}

async function ixPost(jar: CookieJar, ix: InteractionResponse, path: string, body: Json = {}): Promise<HttpResponse> {
  return h.internal('POST', `${IX}/${ix.interaction_id}${path}`, { jar, body: { csrf_token: ix.csrf_token, ...body } });
}

/** Hosted password sign-in (no MFA) → a browser holding an Aethirax session. */
async function hostedSignIn(email: string, jar = new CookieJar()): Promise<CookieJar> {
  const ix = await startInteraction(jar);
  const done = await ixPost(jar, ix, '/login/password', { email, password: STRONG_PASSWORD });
  expect((done.body as InteractionResponse).step.type).toBe('redirect');
  expect(jar.get(SESSION_COOKIE)).toBeDefined();
  return jar;
}

async function security(jar: CookieJar): Promise<Json> {
  const res = await h.internal('GET', `${ACCOUNT}/security`, { jar });
  expect(res.status).toBe(200);
  return res.body as Json;
}

async function portal(jar: CookieJar, method: string, path: string, body: Json = {}): Promise<HttpResponse> {
  const csrf = (await security(jar))['csrf_token'] as string;
  return h.internal(method, `${ACCOUNT}${path}`, { jar, body: { csrf_token: csrf, ...body } });
}

async function registerPasskey(jar: CookieJar, authenticator: SoftAuthenticator, opts: { deviceName?: string; userVerified?: boolean } = {}): Promise<HttpResponse> {
  const options = await portal(jar, 'POST', '/passkeys/registration/options');
  expect(options.status).toBe(200);
  const response = authenticator.register((options.body as { options: { challenge: string; user: { id: string } } }).options, { origin, rpId, userVerified: opts.userVerified ?? true });
  return portal(jar, 'POST', '/passkeys/registration', { response, ...(opts.deviceName && { device_name: opts.deviceName }) });
}

/** A verified user with a hosted session and one registered passkey. */
async function userWithPasskey(prefix: string, synced = false) {
  const { email, userId, jar: legacyJar } = await h.createVerifiedUser(prefix);
  const jar = await hostedSignIn(email);
  const authenticator = new SoftAuthenticator({ synced });
  const reg = await registerPasskey(jar, authenticator, { deviceName: 'Test laptop' });
  expect(reg.status).toBe(200);
  return { email, userId, jar, legacyJar, authenticator };
}

async function passkeyLogin(jar: CookieJar, authenticator: SoftAuthenticator, opts: { userVerified?: boolean; origin?: string; rpId?: string; counter?: number } = {}) {
  const ix = await startInteraction(jar);
  const optionsRes = await ixPost(jar, ix, '/passkey/options');
  const options = (optionsRes.body as { options: { challenge: string; allowCredentials?: unknown[] } }).options;
  const response = authenticator.assert(options, {
    origin: opts.origin ?? origin,
    rpId: opts.rpId ?? rpId,
    userVerified: opts.userVerified ?? true,
    ...(opts.counter !== undefined && { counter: opts.counter }),
  });
  const res = await ixPost(jar, ix, '/login/passkey', { response });
  return { ix, options, response, res };
}

async function setStepUpAge(jar: CookieJar, ageMs: number): Promise<void> {
  const hash = createHash('sha256').update(jar.get(SESSION_COOKIE)!).digest('hex');
  const auth = JSON.parse((await h.redis.hget(`sess:${hash}`, 'a'))!) as Json;
  auth['lastStepUpAt'] = new Date(Date.now() - ageMs).toISOString();
  await h.redis.hset(`sess:${hash}`, 'a', JSON.stringify(auth));
}

// ---------------------------------------------------------------------------
describe('registration (§9.2)', () => {
  test('a fresh session registers a discoverable passkey; listed without key material; audited and notified', async () => {
    const { jar, userId, email } = await userWithPasskey('pk-register', true);
    const view = await security(jar);
    const passkeys = view['passkeys'] as Json[];
    expect(passkeys).toHaveLength(1);
    expect(passkeys[0]!['device_name']).toBe('Test laptop');
    expect(passkeys[0]!['synced']).toBe(true);
    expect(JSON.stringify(view)).not.toMatch(/public_?key|credential_?id/i);

    const prisma = getPrismaClient();
    await Bun.sleep(50);
    expect(await prisma.auditLog.count({ where: { user_id: userId, event_type: 'passkey_added' } })).toBe(1);
    const notice = await prisma.outboxEvent.findFirst({ where: { to_address: email, template: 'security_notification' }, orderBy: { created_at: 'desc' } });
    expect(JSON.stringify(notice?.payload)).toContain('passkey_added');
  });

  test('registration options require discoverable credentials, UV preferred, attestation none, and exclude existing credentials', async () => {
    const { jar, authenticator } = await userWithPasskey('pk-options');
    const res = await portal(jar, 'POST', '/passkeys/registration/options');
    const options = (res.body as { options: Json }).options;
    expect(options['attestation']).toBe('none');
    expect(options['authenticatorSelection']).toMatchObject({ residentKey: 'required', userVerification: 'preferred' });
    expect((options['rp'] as Json)['id']).toBe(rpId);
    expect((options['excludeCredentials'] as Json[]).map((c) => c['id'])).toEqual([authenticator.id]);
  });

  test('registration without a fresh step-up is refused', async () => {
    const { email } = await h.createVerifiedUser('pk-stale');
    const jar = await hostedSignIn(email);
    await setStepUpAge(jar, 60 * 60 * 1000);
    const res = await portal(jar, 'POST', '/passkeys/registration/options');
    expect(res.status).toBe(403);
    expect((res.body as { error: { code: string } }).error.code).toBe('STEP_UP_REQUIRED');
  });

  test('wrong origin, wrong RP ID and a reused challenge are rejected', async () => {
    const { email } = await h.createVerifiedUser('pk-reg-neg');
    const jar = await hostedSignIn(email);
    for (const ceremony of [{ origin: 'https://evil.example.test', rpId }, { origin, rpId: 'evil.example.test' }]) {
      const options = await portal(jar, 'POST', '/passkeys/registration/options');
      const response = new SoftAuthenticator().register((options.body as { options: { challenge: string; user: { id: string } } }).options, ceremony);
      const res = await portal(jar, 'POST', '/passkeys/registration', { response });
      expect(res.status).toBe(401);
      expect((res.body as { error: { code: string } }).error.code).toBe('PASSKEY_VERIFICATION_FAILED');
    }
    const options = await portal(jar, 'POST', '/passkeys/registration/options');
    const response = new SoftAuthenticator().register((options.body as { options: { challenge: string; user: { id: string } } }).options, { origin, rpId });
    expect((await portal(jar, 'POST', '/passkeys/registration', { response })).status).toBe(200);
    expect((await portal(jar, 'POST', '/passkeys/registration', { response })).status).toBe(401);
  });
});

describe('usernameless login (§9.2)', () => {
  test('login options never reveal accounts: empty allowCredentials, no user', async () => {
    const { options } = await passkeyLogin(new CookieJar(), new SoftAuthenticator());
    expect(options.allowCredentials ?? []).toEqual([]);
  });

  test('a UV passkey signs in at AAL2 with amr pop+mfa (via the OIDC flow)', async () => {
    const { authenticator, userId } = await userWithPasskey('pk-login');
    const jar = new CookieJar();
    const verifier = randomBytes(32).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const authorize = await h.http('GET', `/oauth/authorize?${new URLSearchParams({
      response_type: 'code', client_id: client.client.clientId, redirect_uri: REDIRECT, scope: 'openid',
      state: 's', nonce: 'n', code_challenge: challenge, code_challenge_method: 'S256',
    })}`, { jar, origin: null });
    const interactionId = new URL(authorize.headers.get('location')!).searchParams.get('interaction')!;
    const view = (await h.internal('GET', `${IX}/${interactionId}`, { jar })).body as InteractionResponse;
    expect(view.step.type === 'show_login' && view.step.methods.passkey).toBe(true);
    const options = ((await ixPost(jar, view, '/passkey/options')).body as { options: { challenge: string } }).options;
    const done = await ixPost(jar, view, '/login/passkey', { response: authenticator.assert(options, { origin, rpId, userVerified: true }) });
    const step = (done.body as InteractionResponse).step;
    expect(step.type).toBe('redirect');
    const code = new URL((step as { location: string }).location).searchParams.get('code')!;
    const tokens = await fetch(`${h.baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${client.client.clientId}:${client.secret}`).toString('base64')}` },
      body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier }),
    });
    const id = decodeJwt(((await tokens.json()) as Json)['id_token'] as string);
    expect(id.sub).toBe(userId);
    expect(id['acr']).toBe('urn:aethirax:acr:aal2');
    expect(id['amr']).toEqual(['pop', 'mfa']);
  });

  test('without user verification the session is AAL1 with amr pop', async () => {
    const { authenticator } = await userWithPasskey('pk-login-nouv');
    const jar = new CookieJar();
    const { res } = await passkeyLogin(jar, authenticator, { userVerified: false });
    expect((res.body as InteractionResponse).step.type).toBe('redirect');
    const hash = createHash('sha256').update(jar.get(SESSION_COOKIE)!).digest('hex');
    const auth = JSON.parse((await h.redis.hget(`sess:${hash}`, 'a'))!) as Json;
    expect(auth['acr']).toBe('urn:aethirax:acr:aal1');
    expect(auth['amr']).toEqual(['pop']);
  });

  test('wrong origin, wrong RP ID, reused challenge and unknown credentials fail identically', async () => {
    const { authenticator } = await userWithPasskey('pk-login-neg');
    const failures: HttpResponse[] = [];
    failures.push((await passkeyLogin(new CookieJar(), authenticator, { origin: 'https://evil.example.test' })).res);
    failures.push((await passkeyLogin(new CookieJar(), authenticator, { rpId: 'evil.example.test' })).res);
    failures.push((await passkeyLogin(new CookieJar(), new SoftAuthenticator())).res); // unknown credential

    // Challenge reuse: the same (valid) response presented twice.
    const jar = new CookieJar();
    const first = await passkeyLogin(jar, authenticator);
    expect((first.res.body as InteractionResponse).step.type).toBe('redirect');
    const jar2 = new CookieJar();
    const ix2 = await startInteraction(jar2);
    failures.push(await ixPost(jar2, ix2, '/login/passkey', { response: first.response }));

    for (const failure of failures) {
      expect(failure.status).toBe(401);
      expect(failure.body).toEqual(failures[0]!.body);
    }
    expect((failures[0]!.body as { error: { code: string } }).error.code).toBe('PASSKEY_VERIFICATION_FAILED');
  });

  test('sign counter: synced passkeys stay at 0; a counter going backwards is logged, not fatal', async () => {
    const synced = await userWithPasskey('pk-counter-synced', true);
    for (let i = 0; i < 2; i++) {
      const { res } = await passkeyLogin(new CookieJar(), synced.authenticator, { counter: 0 });
      expect((res.body as InteractionResponse).step.type).toBe('redirect');
    }

    const bound = await userWithPasskey('pk-counter-bound');
    expect(((await passkeyLogin(new CookieJar(), bound.authenticator, { counter: 5 })).res.body as InteractionResponse).step.type).toBe('redirect');
    expect(((await passkeyLogin(new CookieJar(), bound.authenticator, { counter: 7 })).res.body as InteractionResponse).step.type).toBe('redirect');
    const prisma = getPrismaClient();
    const row = await prisma.webAuthnCredential.findFirst({ where: { user_id: bound.userId } });
    expect(Number(row!.sign_count)).toBe(7);
    const backwards = await passkeyLogin(new CookieJar(), bound.authenticator, { counter: 3 });
    expect((backwards.res.body as InteractionResponse).step.type).toBe('redirect');
    await Bun.sleep(50);
    expect(await prisma.auditLog.count({ where: { user_id: bound.userId, event_type: 'security.passkey_counter_anomaly' } })).toBe(1);
    expect(Number((await prisma.webAuthnCredential.findFirst({ where: { user_id: bound.userId } }))!.sign_count)).toBe(7);
  });
});

describe('passkey as a second factor and for step-up', () => {
  test('a passkey account signing in with a password must complete the passkey step', async () => {
    const { email, authenticator } = await userWithPasskey('pk-mfa');
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const login = await ixPost(jar, ix, '/login/password', { email, password: STRONG_PASSWORD });
    const step = (login.body as InteractionResponse).step;
    expect(step.type).toBe('show_mfa');
    expect(step.type === 'show_mfa' && step.methods).toContain('passkey');
    const options = ((await ixPost(jar, login.body as InteractionResponse, '/passkey/options')).body as { options: { challenge: string; allowCredentials: Json[] } }).options;
    expect(options.allowCredentials.map((c) => c['id'])).toEqual([authenticator.id]);
    const done = await ixPost(jar, login.body as InteractionResponse, '/mfa/passkey', { response: authenticator.assert(options, { origin, rpId, userVerified: false }) });
    expect((done.body as InteractionResponse).step.type).toBe('redirect');
  });

  test('step-up requires user verification', async () => {
    const { jar, authenticator } = await userWithPasskey('pk-stepup');
    await setStepUpAge(jar, 60 * 60 * 1000);
    expect((await security(jar))['step_up']).toMatchObject({ fresh: false, methods: ['passkey'] });

    const opts1 = ((await portal(jar, 'POST', '/step-up/passkey/options')).body as { options: { challenge: string; userVerification: string } }).options;
    expect(opts1.userVerification).toBe('required');
    const noUv = await portal(jar, 'POST', '/step-up/passkey', { response: authenticator.assert(opts1, { origin, rpId, userVerified: false }) });
    expect(noUv.status).toBe(401);

    const opts2 = ((await portal(jar, 'POST', '/step-up/passkey/options')).body as { options: { challenge: string } }).options;
    const ok = await portal(jar, 'POST', '/step-up/passkey', { response: authenticator.assert(opts2, { origin, rpId, userVerified: true }) });
    expect(ok.status).toBe(200);
    expect(((ok.body as Json)['step_up'] as Json)['fresh']).toBe(true);
  });

  test('the legacy password API refuses passkey-only accounts instead of downgrading them', async () => {
    const { email } = await userWithPasskey('pk-legacy');
    const jar = await h.newBrowser();
    const res = await h.http('POST', '/api/v1/auth/login', { jar, body: { email, password: STRONG_PASSWORD } });
    expect(res.status).toBe(403);
    expect((res.body as { error: { code: string } }).error.code).toBe('PASSKEY_SIGN_IN_REQUIRED');
  });
});

describe('credential management (§9.3)', () => {
  test('rename; revoke requires a fresh step-up; revocation is audited and notified', async () => {
    const { jar, userId, email } = await userWithPasskey('pk-manage');
    const id = ((await security(jar))['passkeys'] as Json[])[0]!['id'] as string;
    const renamed = await portal(jar, 'PATCH', `/passkeys/${id}`, { device_name: 'Work phone' });
    expect(((renamed.body as Json)['passkeys'] as Json[])[0]!['device_name']).toBe('Work phone');

    await setStepUpAge(jar, 60 * 60 * 1000);
    expect((await portal(jar, 'DELETE', `/passkeys/${id}`)).status).toBe(403);
    await setStepUpAge(jar, 0);
    const revoked = await portal(jar, 'DELETE', `/passkeys/${id}`);
    expect(revoked.status).toBe(200);
    expect((revoked.body as Json)['passkeys']).toEqual([]);

    await Bun.sleep(50);
    const prisma = getPrismaClient();
    expect(await prisma.auditLog.count({ where: { user_id: userId, event_type: 'passkey_removed' } })).toBe(1);
    const notices = await prisma.outboxEvent.findMany({ where: { to_address: email, template: 'security_notification' } });
    expect(notices.some((n) => JSON.stringify(n.payload).includes('passkey_removed'))).toBe(true);
  });

  test("another user's passkey cannot be renamed or revoked", async () => {
    const a = await userWithPasskey('pk-bola-a');
    const b = await userWithPasskey('pk-bola-b');
    const idA = ((await security(a.jar))['passkeys'] as Json[])[0]!['id'] as string;
    expect((await portal(b.jar, 'PATCH', `/passkeys/${idA}`, { device_name: 'mine now' })).status).toBe(404);
    expect((await portal(b.jar, 'DELETE', `/passkeys/${idA}`)).status).toBe(404);
  });

  test('removing the last second factor with a short password requires a password change first (§6.1)', async () => {
    const { jar, userId } = await userWithPasskey('pk-last');
    await getPrismaClient().user.update({ where: { id: userId }, data: { password_requires_second_factor: true } });
    const id = ((await security(jar))['passkeys'] as Json[])[0]!['id'] as string;
    const res = await portal(jar, 'DELETE', `/passkeys/${id}`);
    expect(res.status).toBe(409);
    expect((res.body as { error: { code: string } }).error.code).toBe('PASSWORD_CHANGE_REQUIRED');
  });

  test('TOTP setup returns a server-rendered QR; recovery codes are shown once on regenerate', async () => {
    const { jar } = await userWithPasskey('pk-totp');
    const setup = await portal(jar, 'POST', '/totp/setup');
    expect(setup.status).toBe(200);
    const body = setup.body as Json;
    expect(String(body['qr_svg'])).toStartWith('<svg');
    expect(String(body['otpauth_uri'])).toStartWith('otpauth://totp/');
    const activate = await portal(jar, 'POST', '/totp/activate', { code: h.totpNow(body['secret'] as string) });
    expect(activate.status).toBe(200);
    expect(((activate.body as Json)['recovery_codes'] as string[]).length).toBeGreaterThan(0);
    const regen = await portal(jar, 'POST', '/recovery-codes');
    expect(regen.status).toBe(200);
    expect((await security(jar))['recovery_codes']).toEqual({ remaining: ((regen.body as Json)['recovery_codes'] as string[]).length });
  });

  test('the portal requires the Aethirax session and a session-bound CSRF token', async () => {
    expect((await h.internal('GET', `${ACCOUNT}/security`, { jar: new CookieJar() })).status).toBe(401);
    const { jar } = await userWithPasskey('pk-csrf');
    const res = await h.internal('POST', `${ACCOUNT}/passkeys/registration/options`, { jar, body: { csrf_token: 'x'.repeat(40) } });
    expect(res.status).toBe(403);
  });
});
