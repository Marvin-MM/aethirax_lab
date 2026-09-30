/**
 * Phase 10 — kill switches (§14.5): each key disables its feature with a
 * clear, non-leaky error, the hosted UI hides disabled options, and every
 * toggle is audited.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';
import { createHash, randomBytes } from 'node:crypto';
import type { InteractionResponse } from '@aethirax/contracts';
import { startHarness, uniqueEmail, CookieJar, STRONG_PASSWORD, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import type { OAuthClient } from '../../src/contexts/oidc/domain/client.js';

let h: Harness;
let client: { client: OAuthClient; secret: string };
const actor = { id: null, ipAddress: '127.0.0.1', userAgent: 'kill-switch-test' };
const IX = '/internal/interaction/v1/interactions';

beforeAll(async () => {
  h = await startHarness();
  const reg = await h.container.oidc.registration.register({ name: 'Killable', type: 'confidential_web', redirectUris: ['https://killable.example.test/cb'] });
  client = { client: reg.client, secret: reg.clientSecret! };
});

afterEach(async () => {
  for (const s of await h.container.killSwitches.list()) {
    if (s.enabled) await h.container.killSwitches.set(s.key, false, 'test cleanup', actor);
  }
});

afterAll(async () => {
  await h.close();
});

const engage = (key: string) => h.container.killSwitches.set(key, true, 'incident drill', actor);
const code = (res: { body: unknown }) => (res.body as { error: { code: string } }).error.code;

describe('kill switches (§14.5)', () => {
  test('password_login: hosted and legacy sign-in refused; the login step hides the option', async () => {
    const { email } = await h.createVerifiedUser('ks-password');
    await engage('password_login');
    const jar = new CookieJar();
    const ix = (await h.internal('POST', IX, { jar, body: {} })).body as InteractionResponse;
    expect(ix.step.type === 'show_login' && ix.step.methods.password).toBe(false);
    const hosted = await h.internal('POST', `${IX}/${ix.interaction_id}/login/password`, { jar, body: { csrf_token: ix.csrf_token, email, password: STRONG_PASSWORD } });
    expect(hosted.status).toBe(503);
    expect(code(hosted)).toBe('FEATURE_DISABLED');
    const legacy = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email, password: STRONG_PASSWORD } });
    expect(legacy.status).toBe(503);
    // The message does not reveal anything about the account.
    expect(JSON.stringify(legacy.body)).not.toContain(email);
  });

  test('signup: hosted signup is hidden and refused; legacy signup refused', async () => {
    await engage('signup');
    const jar = new CookieJar();
    const ix = (await h.internal('POST', IX, { jar, body: {} })).body as InteractionResponse;
    expect(ix.step.type === 'show_login' && ix.step.signup_allowed).toBe(false);
    const legacy = await h.http('POST', '/api/v1/auth/signup', { jar: await h.newBrowser(), body: { email: uniqueEmail('ks'), password: STRONG_PASSWORD, first_name: 'K', last_name: 'S' } });
    expect(legacy.status).toBe(503);
  });

  test('social:<provider>: hidden from the login step and refused on the legacy API', async () => {
    await engage('social:google');
    const ix = (await h.internal('POST', IX, { jar: new CookieJar(), body: {} })).body as InteractionResponse;
    expect(ix.step.type === 'show_login' && ix.step.methods.social).not.toContain('google');
    const legacy = await h.http('GET', '/api/v1/auth/oauth/google/authorize', { origin: null });
    expect(legacy.status).toBe(503);
  });

  test('otp_email: verification codes are not sent', async () => {
    const { jar } = await h.createVerifiedUser('ks-otp');
    await engage('otp_email');
    const res = await h.http('POST', '/api/v1/auth/verify-email/send', { jar });
    expect(res.status).toBe(503);
  });

  test('client:<id>: authorize returns temporarily_unavailable to the client; token endpoint 503', async () => {
    await engage(`client:${client.client.clientId}`);
    const verifier = randomBytes(32).toString('base64url');
    const res = await h.http('GET', `/oauth/authorize?${new URLSearchParams({
      response_type: 'code', client_id: client.client.clientId, redirect_uri: client.client.redirectUris[0]!, scope: 'openid',
      state: 's', nonce: 'n', code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
    })}`, { origin: null });
    expect(new URL(res.headers.get('location')!).searchParams.get('error')).toBe('temporarily_unavailable');
    const token = await fetch(`${h.baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${client.client.clientId}:${client.secret}`).toString('base64')}` },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: 'x' }),
    });
    expect(token.status).toBe(503);
    expect(((await token.json()) as { error: string }).error).toBe('temporarily_unavailable');
  });

  test('account_api and legacy_direct_auth_api', async () => {
    await engage('account_api');
    const api = await fetch(`${h.baseUrl}/api/account/v1/me`, { headers: { authorization: 'Bearer x' } });
    expect(api.status).toBe(503);
    await engage('legacy_direct_auth_api');
    const legacy = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email: uniqueEmail('x'), password: 'x' } });
    expect(legacy.status).toBe(503);
  });

  test('toggles take effect immediately, are audited, and unknown keys are refused', async () => {
    await engage('signup');
    expect(await h.container.killSwitches.isEngaged('signup')).toBe(true);
    await h.container.killSwitches.set('signup', false, 'resolved', actor);
    expect(await h.container.killSwitches.isEngaged('signup')).toBe(false);
    await Bun.sleep(50);
    const audits = await getPrismaClient().auditLog.findMany({ where: { event_type: 'kill_switch_changed', metadata: { path: ['key'], equals: 'signup' } } });
    expect(audits.length).toBeGreaterThanOrEqual(2);
    expect(audits.every((a) => a.actor_type === 'admin')).toBe(true);
    await expect(h.container.killSwitches.set('everything', true, null, actor)).rejects.toThrow();
  });
});
