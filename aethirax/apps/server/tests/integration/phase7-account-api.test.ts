/**
 * Phase 7 — Account API (§11.5): audience and scope enforcement, BOLA on
 * every `{handle}` / `{client_id}`, `is_current`, back-channel logout on
 * session revocation, RFC 9470 step-up challenge, no secrets in responses.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { createHash, randomBytes } from 'node:crypto';
import { decodeJwt } from 'jose';
import type { InteractionResponse } from '@aethirax/contracts';
import { startHarness, CookieJar, STRONG_PASSWORD, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import type { OAuthClient } from '../../src/contexts/oidc/domain/client.js';
import { ACCOUNT_API_SCOPES } from '../../src/contexts/oidc/domain/scopes.js';

let h: Harness;
let resource: string;
let portalApp: { client: OAuthClient; secret: string }; // product that shows the account UI
let otherApp: { client: OAuthClient; secret: string };
let thirdApp: { client: OAuthClient; secret: string };

const SESSION_COOKIE = '__Host-aethirax_session';
const ALL_ACCOUNT_SCOPES = ACCOUNT_API_SCOPES.join(' ');

type Json = Record<string, unknown>;

beforeAll(async () => {
  h = await startHarness();
  resource = h.env.ACCOUNT_API_RESOURCE!;
  const reg = h.container.oidc.registration;
  const register = async (name: string, withAccountApi: boolean) => {
    const r = await reg.register({
      name,
      type: 'confidential_web',
      redirectUris: [`https://${name.toLowerCase().replace(/\s/g, '-')}.example.test/cb`],
      returnUrls: [`https://${name.toLowerCase().replace(/\s/g, '-')}.example.test/settings`],
      backchannelLogoutUri: `https://${name.toLowerCase().replace(/\s/g, '-')}.example.test/bcl`,
      ...(withAccountApi && {
        allowedScopes: ['openid', 'profile', 'email', 'offline_access', ...ACCOUNT_API_SCOPES],
        allowedResources: [resource],
      }),
    });
    return { client: r.client, secret: r.clientSecret! };
  };
  portalApp = await register('Portal App', true);
  otherApp = await register('Other App', false);
  thirdApp = await register('Third App', false);
});

afterAll(async () => {
  await h.close();
});

// ---------------------------------------------------------------------------
function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

/** Code flow through the hosted interaction (logs in when the browser has no session). */
async function tokens(jar: CookieJar, app: { client: OAuthClient; secret: string }, email: string, opts: { scope?: string; resource?: string } = {}): Promise<Json> {
  const { verifier, challenge } = pkce();
  const params = new URLSearchParams({
    response_type: 'code', client_id: app.client.clientId, redirect_uri: app.client.redirectUris[0]!,
    scope: opts.scope ?? 'openid', state: 's', nonce: 'n', code_challenge: challenge, code_challenge_method: 'S256',
    ...(opts.resource && { resource: opts.resource }),
  });
  const res = await h.http('GET', `/oauth/authorize?${params}`, { jar, origin: null });
  let location = res.headers.get('location')!;
  if (location.includes('/login?interaction=')) {
    const id = new URL(location).searchParams.get('interaction')!;
    const view = (await h.internal('GET', `/internal/interaction/v1/interactions/${id}`, { jar })).body as InteractionResponse;
    const done = await h.internal('POST', `/internal/interaction/v1/interactions/${id}/login/password`, { jar, body: { csrf_token: view.csrf_token, email, password: STRONG_PASSWORD } });
    location = ((done.body as InteractionResponse).step as { location: string }).location;
  }
  const code = new URL(location).searchParams.get('code');
  if (!code) throw new Error(`no code: ${location}`);
  const tokenRes = await fetch(`${h.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${app.client.clientId}:${app.secret}`).toString('base64')}` },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: app.client.redirectUris[0]!, code_verifier: verifier }),
  });
  expect(tokenRes.status).toBe(200);
  return (await tokenRes.json()) as Json;
}

async function accountToken(jar: CookieJar, email: string, scope = ALL_ACCOUNT_SCOPES): Promise<string> {
  return (await tokens(jar, portalApp, email, { scope: `openid ${scope}`, resource }))['access_token'] as string;
}

async function api(method: string, path: string, token: string | null) {
  const res = await fetch(`${h.baseUrl}/api/account/v1${path}`, { method, headers: token ? { authorization: `Bearer ${token}` } : {} });
  const text = await res.text();
  return { status: res.status, headers: res.headers, text, json: (text ? JSON.parse(text) : null) as Json };
}

async function signedInUser(prefix: string) {
  const { email, userId } = await h.createVerifiedUser(prefix);
  const jar = new CookieJar();
  const token = await accountToken(jar, email);
  return { email, userId, jar, token, sid: decodeJwt(token)['sid'] as string };
}

// ---------------------------------------------------------------------------
describe('token requirements (§11.1–§11.2)', () => {
  test('the Account API token has aud = the Account API and only Account API scopes', async () => {
    const { token } = await signedInUser('acct-aud');
    const claims = decodeJwt(token);
    expect(claims.aud).toBe(resource);
    expect(String(claims['scope']).split(' ').filter((s) => s !== 'openid').every((s) => s.startsWith('account:'))).toBe(true);
  });

  test('a product token (aud = client) is rejected; missing and invalid tokens too', async () => {
    const { email } = await h.createVerifiedUser('acct-wrong-aud');
    const product = (await tokens(new CookieJar(), otherApp, email))['access_token'] as string;
    const res = await api('GET', '/me', product);
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain('error="invalid_token"');
    expect((await api('GET', '/me', null)).status).toBe(401);
    expect((await api('GET', '/me', 'not-a-token')).status).toBe(401);
  });

  test('a missing scope is rejected with insufficient_scope', async () => {
    const { email } = await h.createVerifiedUser('acct-scope');
    const token = await accountToken(new CookieJar(), email, 'account:profile.read');
    expect((await api('GET', '/me', token)).status).toBe(200);
    const res = await api('GET', '/sessions', token);
    expect(res.status).toBe(403);
    expect(res.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
    expect(res.headers.get('www-authenticate')).toContain('scope="account:sessions.read"');
  });

  test('Account API scopes without resource=<Account API> are refused at authorize', async () => {
    const { verifier: _v, challenge } = pkce();
    void _v;
    const res = await h.http('GET', `/oauth/authorize?${new URLSearchParams({
      response_type: 'code', client_id: portalApp.client.clientId, redirect_uri: portalApp.client.redirectUris[0]!,
      scope: 'openid account:profile.read', state: 's', nonce: 'n', code_challenge: challenge, code_challenge_method: 'S256',
    })}`, { origin: null });
    expect(new URL(res.headers.get('location')!).searchParams.get('error')).toBe('invalid_scope');
  });
});

describe('profile, sessions and apps (§11.3)', () => {
  test('/me and /sessions with is_current and the apps under each session', async () => {
    const { token, email, userId, jar, sid } = await signedInUser('acct-sessions');
    await tokens(jar, otherApp, email); // SSO: same session, second app
    const me = await api('GET', '/me', token);
    expect(me.json).toMatchObject({ sub: userId, email, email_verified: true });

    // A second session on another browser.
    await tokens(new CookieJar(), thirdApp, email);
    const res = await api('GET', '/sessions', token);
    const sessions = res.json['sessions'] as Json[];
    expect(sessions.length).toBeGreaterThanOrEqual(2);
    const current = sessions.find((s) => s['is_current'])!;
    expect(current['handle']).toBe(sid);
    expect(sessions.filter((s) => s['is_current'])).toHaveLength(1);
    expect((current['apps'] as Json[]).map((a) => a['client_id']).sort()).toEqual([otherApp.client.clientId, portalApp.client.clientId].sort());
    expect(String(current['ip_address'])).toMatch(/\*/);
    expect(res.text).not.toContain(jar.get(SESSION_COOKIE)!);
  });

  test('/apps groups grants by client; revoking the calling app itself is refused', async () => {
    const { token, email, jar } = await signedInUser('acct-apps');
    await tokens(jar, otherApp, email);
    const apps = (await api('GET', '/apps', token)).json['apps'] as Json[];
    expect(apps.map((a) => a['client_id']).sort()).toEqual([otherApp.client.clientId, portalApp.client.clientId].sort());
    const self = await api('DELETE', `/apps/${portalApp.client.clientId}`, token);
    expect(self.status).toBe(403);
    const revoke = await api('DELETE', `/apps/${otherApp.client.clientId}`, token);
    expect(revoke.status).toBe(204);
    expect(((await api('GET', '/apps', token)).json['apps'] as Json[]).map((a) => a['client_id'])).toEqual([portalApp.client.clientId]);
  });

  test('/security has no secrets or credential IDs; /activity is paginated with masked IPs', async () => {
    const { token } = await signedInUser('acct-security');
    const security = await api('GET', '/security', token);
    expect(security.json).toMatchObject({ totp_enabled: false, passkeys: { count: 0, names: [] }, recovery_email_set: false, password_set: true });
    expect(security.text).not.toMatch(/secret|credential_id|hash/i);

    const page1 = await api('GET', '/activity?limit=1', token);
    expect((page1.json['items'] as Json[])).toHaveLength(1);
    expect(page1.json['next_cursor']).toBeTruthy();
    const page2 = await api('GET', `/activity?limit=1&cursor=${page1.json['next_cursor']}`, token);
    expect((page2.json['items'] as Json[])[0]!['id']).not.toBe((page1.json['items'] as Json[])[0]!['id']);
    for (const item of [...(page1.json['items'] as Json[]), ...(page2.json['items'] as Json[])]) {
      expect(String(item['ip_address'])).not.toMatch(/^\d+\.\d+\.\d+\.\d+$/);
    }
  });
});

describe('BOLA (§11.5)', () => {
  test("a user can neither see nor revoke another user's sessions or apps", async () => {
    const a = await signedInUser('acct-bola-a');
    const b = await signedInUser('acct-bola-b');
    await tokens(a.jar, thirdApp, a.email);

    const bSessions = (await api('GET', '/sessions', b.token)).json['sessions'] as Json[];
    expect(bSessions.some((s) => s['handle'] === a.sid)).toBe(false);
    expect((await api('DELETE', `/sessions/${a.sid}`, b.token)).status).toBe(404);
    expect((await api('DELETE', '/sessions/ses_doesnotexist', b.token)).status).toBe(404);
    // B has never authorized thirdApp: 404, and A's grant is untouched.
    expect((await api('DELETE', `/apps/${thirdApp.client.clientId}`, b.token)).status).toBe(404);
    expect((await api('DELETE', '/apps/unknown-client', b.token)).status).toBe(404);
    expect(((await api('GET', '/apps', a.token)).json['apps'] as Json[]).map((x) => x['client_id'])).toContain(thirdApp.client.clientId);
    expect(await h.container.sessionService.findByHandle(a.sid)).not.toBeNull();
  });
});

describe('revocation (§11.3)', () => {
  test('revoking a session sends back-channel logout for each client under it', async () => {
    const { token, email, userId } = await signedInUser('acct-revoke');
    // A second browser session with two apps.
    const other = new CookieJar();
    const t1 = await tokens(other, otherApp, email);
    await tokens(other, thirdApp, email);
    const otherSid = decodeJwt(t1['id_token'] as string)['sid'] as string;

    const res = await api('DELETE', `/sessions/${otherSid}`, token);
    expect(res.status).toBe(204);
    expect(await h.container.sessionService.findByHandle(otherSid)).toBeNull();
    const events = await getPrismaClient().outboxEvent.findMany({ where: { kind: 'backchannel_logout', payload: { path: ['sid'], equals: otherSid } } });
    expect(events.map((e) => (e.payload as Json)['clientId']).sort()).toEqual([otherApp.client.clientId, thirdApp.client.clientId].sort());
    const grants = await getPrismaClient().oAuthGrant.findMany({ where: { user_id: userId, sso_session_handle: otherSid } });
    expect(grants.every((g) => g.revoked_at !== null)).toBe(true);
  });

  test('revoke-others keeps the current session; revoking the current session ends it', async () => {
    const { token, email, sid } = await signedInUser('acct-others');
    await tokens(new CookieJar(), otherApp, email);
    await tokens(new CookieJar(), otherApp, email);
    const res = await api('POST', '/sessions/revoke-others', token);
    // The two other browsers plus the legacy signup session.
    expect(res.json['revoked']).toBe(3);
    const sessions = (await api('GET', '/sessions', token)).json['sessions'] as Json[];
    expect(sessions.map((s) => s['handle'])).toEqual([sid]);

    expect((await api('DELETE', `/sessions/${sid}`, token)).status).toBe(204);
    expect(await h.container.sessionService.findByHandle(sid)).toBeNull();
    // The token's grant was under that session: it is revoked too.
    expect((await api('GET', '/me', token)).status).toBe(401);
  });

  test('a stale auth_time gets the RFC 9470 step-up challenge', async () => {
    const { email } = await h.createVerifiedUser('acct-stale');
    const jar = new CookieJar();
    await accountToken(jar, email);
    // Age the session's authentication by 13 hours, then get a fresh token silently.
    const hash = createHash('sha256').update(jar.get(SESSION_COOKIE)!).digest('hex');
    const auth = JSON.parse((await h.redis.hget(`sess:${hash}`, 'a'))!) as Json;
    auth['authTime'] = new Date(Date.now() - 13 * 60 * 60 * 1000).toISOString();
    await h.redis.hset(`sess:${hash}`, 'a', JSON.stringify(auth));
    const stale = await accountToken(jar, email);

    expect((await api('GET', '/sessions', stale)).status).toBe(200);
    const res = await api('POST', '/sessions/revoke-others', stale);
    expect(res.status).toBe(401);
    const challenge = res.headers.get('www-authenticate')!;
    expect(challenge).toContain('error="insufficient_user_authentication"');
    expect(challenge).toContain('max_age="43200"');
    expect((await api('DELETE', `/apps/${otherApp.client.clientId}`, stale)).status).toBe(401);
  });
});

describe('hosted deep links (§11.4)', () => {
  test('return_to is honoured only on an exact match with the registered return URLs', async () => {
    const base = `/internal/interaction/v1/clients/${otherApp.client.clientId}/return-target`;
    const ok = await h.internal('GET', `${base}?return_to=${encodeURIComponent(otherApp.client.returnUrls[0]!)}`, {});
    expect(ok.body).toMatchObject({ client: { client_id: otherApp.client.clientId }, return_to: otherApp.client.returnUrls[0] });
    const bad = await h.internal('GET', `${base}?return_to=${encodeURIComponent(`${otherApp.client.returnUrls[0]}/../evil`)}`, {});
    expect((bad.body as Json)['return_to']).toBeNull();
  });
});
