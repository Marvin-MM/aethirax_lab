/**
 * Phase 12 — backend support for the hosted UI (§17.3, §17.5): social
 * sign-in inside interactions (with account linking), Path A password reset
 * and the account portal views (profile, password, sessions, apps,
 * activity, recovery e-mail, sign-out).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import type { AccountOverview, InteractionResponse, SecurityView, SocialStartResponse } from '@aethirax/contracts';
import { startHarness, stubOAuthCode, CookieJar, STRONG_PASSWORD, OTHER_STRONG_PASSWORD, uniqueEmail, type Harness, type HttpResponse } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';

let h: Harness;

const SESSION_COOKIE = '__Host-aethirax_session';
const IX = '/internal/interaction/v1/interactions';
const ACCOUNT = '/internal/interaction/v1/account';

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

type Json = Record<string, unknown>;

async function startInteraction(jar: CookieJar): Promise<InteractionResponse> {
  const res = await h.internal('POST', IX, { jar, body: {} });
  expect(res.status).toBe(200);
  return res.body as InteractionResponse;
}

function ixPost(jar: CookieJar, ix: InteractionResponse, path: string, body: Json = {}): Promise<HttpResponse> {
  return h.internal('POST', `${IX}/${ix.interaction_id}${path}`, { jar, body: { csrf_token: ix.csrf_token, ...body } });
}

async function hostedSignIn(email: string, password = STRONG_PASSWORD): Promise<CookieJar> {
  const jar = new CookieJar();
  const ix = await startInteraction(jar);
  const done = await ixPost(jar, ix, '/login/password', { email, password });
  expect((done.body as InteractionResponse).step.type).toBe('redirect');
  expect(jar.get(SESSION_COOKIE)).toBeDefined();
  return jar;
}

async function overview(jar: CookieJar): Promise<AccountOverview> {
  const res = await h.internal('GET', `${ACCOUNT}/overview`, { jar });
  expect(res.status).toBe(200);
  return res.body as AccountOverview;
}

async function portal(jar: CookieJar, method: string, path: string, body: Json = {}): Promise<HttpResponse> {
  const csrf = (await overview(jar)).csrf_token;
  return h.internal(method, `${ACCOUNT}${path}`, { jar, body: { csrf_token: csrf, ...body } });
}

/** Starts social sign-in, then plays the provider's redirect back to the shared callback. */
async function socialCallback(jar: CookieJar, ix: InteractionResponse, profile: { providerUserId: string; email: string; emailVerified?: boolean }) {
  const start = await ixPost(jar, ix, '/social/google');
  expect(start.status).toBe(200);
  const redirectTo = new URL((start.body as SocialStartResponse).redirect_to);
  const state = redirectTo.searchParams.get('state')!;
  const code = stubOAuthCode({ providerUserId: profile.providerUserId, email: profile.email, emailVerified: profile.emailVerified ?? true, firstName: 'Social', lastName: 'User', avatarUrl: null });
  const res = await h.http('GET', `/api/v1/auth/oauth/google/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, { jar, origin: null });
  expect(res.status).toBe(302);
  return new URL(res.headers.get('location')!);
}

describe('social sign-in inside an interaction (§6.6)', () => {
  test('the sign-up step lists the same enabled providers as the sign-in step', async () => {
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const login = ix.step as Extract<InteractionResponse['step'], { type: 'show_login' }>;
    const res = await h.internal('GET', `${IX}/${ix.interaction_id}/signup`, { jar });
    expect(res.status).toBe(200);
    const signup = (res.body as InteractionResponse).step as Extract<InteractionResponse['step'], { type: 'show_signup' }>;
    expect(signup.type).toBe('show_signup');
    expect(signup.social).toEqual(login.methods.social);
    expect(signup.social.length).toBeGreaterThan(0);
  });

  test('an unknown identity with an unused verified e-mail creates an account and signs it in', async () => {
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const email = uniqueEmail('social-new');
    const location = await socialCallback(jar, ix, { providerUserId: `g-${crypto.randomUUID()}`, email });

    const user = await getPrismaClient().user.findUnique({ where: { email }, include: { oauth_accounts: true } });
    expect(user?.email_verified).toBe(true);
    expect(user?.password_hash).toBeNull();
    expect(user?.oauth_accounts).toHaveLength(1);
    // Either signed straight in, or paused at a step (e.g. terms) the hosted UI renders.
    if (location.pathname === '/login') {
      expect(location.searchParams.get('interaction')).toBe(ix.interaction_id);
      const step = (await h.internal('GET', `${IX}/${ix.interaction_id}`, { jar })).body as InteractionResponse;
      expect(['show_terms', 'redirect']).toContain(step.step.type);
    } else {
      expect(jar.get(SESSION_COOKIE)).toBeDefined();
    }
  });

  test("an identity matching an existing account's e-mail is linked only after that account's password", async () => {
    const { email, userId } = await h.createVerifiedUser('social-link');
    const providerUserId = `g-${crypto.randomUUID()}`;
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const location = await socialCallback(jar, ix, { providerUserId, email });
    expect(location.pathname).toBe('/login');
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();

    const pending = (await h.internal('GET', `${IX}/${ix.interaction_id}`, { jar })).body as InteractionResponse;
    expect(pending.step).toMatchObject({ type: 'show_link_account', provider: 'google' });
    expect(await getPrismaClient().oAuthAccount.count({ where: { user_id: userId } })).toBe(0);

    const done = await ixPost(jar, pending, '/login/password', { email, password: STRONG_PASSWORD });
    expect((done.body as InteractionResponse).step.type).toBe('redirect');
    expect(await getPrismaClient().oAuthAccount.count({ where: { user_id: userId, provider_user_id: providerUserId } })).toBe(1);

    // From now on the provider identity signs that account in directly.
    const again = new CookieJar();
    const ix2 = await startInteraction(again);
    const location2 = await socialCallback(again, ix2, { providerUserId, email });
    expect(location2.pathname).not.toBe('/error');
    expect(again.get(SESSION_COOKIE)).toBeDefined();
  });

  test('a pending link can be dropped, and an unverified provider e-mail is refused', async () => {
    const { email } = await h.createVerifiedUser('social-cancel');
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    await socialCallback(jar, ix, { providerUserId: `g-${crypto.randomUUID()}`, email });
    const cancelled = await ixPost(jar, ix, '/link/cancel');
    expect((cancelled.body as InteractionResponse).step.type).toBe('show_login');

    const unverified = await socialCallback(jar, ix, { providerUserId: `g-${crypto.randomUUID()}`, email: uniqueEmail('unverified'), emailVerified: false });
    expect(unverified.searchParams.get('error')).toBe('OAUTH_EMAIL_NOT_VERIFIED');
  });

  test('cancelling at the provider returns to the same interaction', async () => {
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const start = await ixPost(jar, ix, '/social/google');
    const state = new URL((start.body as SocialStartResponse).redirect_to).searchParams.get('state')!;
    const res = await h.http('GET', `/api/v1/auth/oauth/google/callback?error=access_denied&state=${encodeURIComponent(state)}`, { jar, origin: null });
    const location = new URL(res.headers.get('location')!);
    expect(location.searchParams.get('interaction')).toBe(ix.interaction_id);
    expect(location.searchParams.get('error')).toBe('OAUTH_CANCELLED');
  });

  test('a callback without the browser binding cannot resume someone else\'s interaction', async () => {
    const victim = new CookieJar();
    const ix = await startInteraction(victim);
    const start = await ixPost(victim, ix, '/social/google');
    const state = new URL((start.body as SocialStartResponse).redirect_to).searchParams.get('state')!;
    const code = stubOAuthCode({ providerUserId: `g-${crypto.randomUUID()}`, email: uniqueEmail('inject'), emailVerified: true, firstName: 'A', lastName: 'B', avatarUrl: null });
    const attacker = new CookieJar();
    attacker.set('__Host-aethirax_interaction', 'not-the-binding-secret');
    const res = await h.http('GET', `/api/v1/auth/oauth/google/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, { jar: attacker, origin: null });
    expect(new URL(res.headers.get('location')!).pathname).toBe('/error');
    expect(attacker.get(SESSION_COOKIE)).toBeUndefined();
  });
});

describe('password reset by e-mail code (Path A)', () => {
  test('request is generic; the e-mailed code sets a new password', async () => {
    const { email } = await h.createVerifiedUser('hosted-reset');
    const unknown = await h.internal('POST', '/internal/interaction/v1/password-reset/request', { body: { email: uniqueEmail('nobody') } });
    expect(unknown.status).toBe(200);
    expect((await h.internal('POST', '/internal/interaction/v1/password-reset/request', { body: { email } })).body).toEqual(unknown.body);

    await Bun.sleep(300);
    const code = await h.latestEmailOtp(email, 'password_reset_otp');
    const wrong = await h.internal('POST', '/internal/interaction/v1/password-reset/confirm', { body: { email, code: code === '000000' ? '111111' : '000000', new_password: OTHER_STRONG_PASSWORD } });
    expect(wrong.status).toBeGreaterThanOrEqual(400);
    const ok = await h.internal('POST', '/internal/interaction/v1/password-reset/confirm', { body: { email, code, new_password: OTHER_STRONG_PASSWORD } });
    expect(ok.status).toBe(200);
    await hostedSignIn(email, OTHER_STRONG_PASSWORD);
  });
});

describe('account portal (§17.5)', () => {
  test('overview and profile update', async () => {
    const { email } = await h.createVerifiedUser('portal-profile');
    const jar = await hostedSignIn(email);
    const before = await overview(jar);
    expect(before.profile.email).toBe(email);
    expect(before.security.password_set).toBe(true);
    expect(before.recovery_pending).toBe(false);

    const updated = await portal(jar, 'PATCH', '/profile', { first_name: 'Ada', last_name: 'Lovelace' });
    expect(updated.status).toBe(200);
    expect((updated.body as AccountOverview).profile).toMatchObject({ first_name: 'Ada', last_name: 'Lovelace' });
  });

  test('password change needs the current password, signs other sessions out and keeps this one', async () => {
    const { email } = await h.createVerifiedUser('portal-password');
    const other = await hostedSignIn(email);
    const jar = await hostedSignIn(email);
    const wrong = await portal(jar, 'POST', '/password', { current_password: 'not the password', new_password: OTHER_STRONG_PASSWORD });
    expect(wrong.status).toBe(401);
    const ok = await portal(jar, 'POST', '/password', { current_password: STRONG_PASSWORD, new_password: OTHER_STRONG_PASSWORD });
    expect(ok.status).toBe(200);
    expect((await h.internal('GET', `${ACCOUNT}/overview`, { jar })).status).toBe(200);
    expect((await h.internal('GET', `${ACCOUNT}/overview`, { jar: other })).status).toBe(401);
  });

  test('sessions: list with the current one marked, revoke the others, sign out', async () => {
    const { email } = await h.createVerifiedUser('portal-sessions');
    const other = await hostedSignIn(email);
    const jar = await hostedSignIn(email);
    const list = await h.internal('GET', `${ACCOUNT}/sessions`, { jar });
    const sessions = (list.body as { sessions: { handle: string; is_current: boolean; ip_address: string | null }[] }).sessions;
    expect(sessions.filter((s) => s.is_current)).toHaveLength(1);
    expect(sessions.every((s) => s.ip_address === null || s.ip_address.includes('*'))).toBe(true);

    const revoked = await portal(jar, 'POST', '/sessions/revoke-others');
    expect((revoked.body as { revoked: number }).revoked).toBeGreaterThanOrEqual(1);
    expect((await h.internal('GET', `${ACCOUNT}/overview`, { jar: other })).status).toBe(401);

    const out = await portal(jar, 'POST', '/sign-out');
    expect(out.status).toBe(200);
    expect((await h.internal('GET', `${ACCOUNT}/overview`, { jar })).status).toBe(401);
  });

  test("another user's session handle cannot be revoked (BOLA)", async () => {
    const a = await hostedSignIn((await h.createVerifiedUser('portal-bola-a')).email);
    const b = await hostedSignIn((await h.createVerifiedUser('portal-bola-b')).email);
    const bHandle = ((await h.internal('GET', `${ACCOUNT}/sessions`, { jar: b })).body as { sessions: { handle: string }[] }).sessions[0]!.handle;
    const res = await portal(a, 'DELETE', `/sessions/${bHandle}`);
    expect(res.status).toBe(404);
    expect((await h.internal('GET', `${ACCOUNT}/overview`, { jar: b })).status).toBe(200);
  });

  test('apps and activity', async () => {
    const { email } = await h.createVerifiedUser('portal-activity');
    const jar = await hostedSignIn(email);
    const apps = await h.internal('GET', `${ACCOUNT}/apps`, { jar });
    expect((apps.body as { apps: unknown[] }).apps).toEqual([]);
    const activity = await h.internal('GET', `${ACCOUNT}/activity?limit=5`, { jar });
    expect(activity.status).toBe(200);
    expect((activity.body as { items: unknown[] }).items.length).toBeGreaterThan(0);
  });

  test('recovery e-mail: a fresh sign-in may request the change; the code goes to the new address', async () => {
    const { email } = await h.createVerifiedUser('portal-recovery-email');
    const jar = await hostedSignIn(email);
    expect(((await h.internal('GET', `${ACCOUNT}/security`, { jar })).body as SecurityView).recovery_email.email).toBeNull();
    // A session created moments ago is itself a fresh step-up (STEP_UP_FRESHNESS_MINUTES).
    const recovery = uniqueEmail('recovery');
    const res = await portal(jar, 'POST', '/recovery-email', { email: recovery });
    expect(res.status).toBe(200);
    expect((res.body as SecurityView).recovery_email.pending_email).not.toBeNull();
    const code = await h.latestEmailOtp(recovery);
    const verified = await portal(jar, 'POST', '/recovery-email/verify', { code });
    expect(verified.status).toBe(200);
    expect((verified.body as SecurityView).recovery_email).toMatchObject({ email: recovery, verified: true });
  });

  test('every portal route needs the session cookie', async () => {
    for (const path of ['/overview', '/security', '/sessions', '/apps', '/activity']) {
      expect((await h.internal('GET', `${ACCOUNT}${path}`, { jar: new CookieJar() })).status).toBe(401);
    }
  });
});
