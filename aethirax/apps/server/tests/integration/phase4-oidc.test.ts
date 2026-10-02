/**
 * Phase 4 — OIDC provider (§8.13), end to end against real PostgreSQL and
 * Redis: the public OIDC endpoints plus the private Interaction API standing
 * in for the hosted web app.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { createHash, randomBytes } from 'node:crypto';
import { createRemoteJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from 'jose';
import type { InteractionResponse } from '@aethirax/contracts';
import { startHarness, CookieJar, STRONG_PASSWORD, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { decryptWithKeyRing } from '../../src/shared/crypto/encryption.js';
import { resolveKeyRing } from '../../src/shared/crypto/key-ring.js';
import type { OAuthClient } from '../../src/contexts/oidc/domain/client.js';

let h: Harness;
let web: { client: OAuthClient; secret: string };
let otherWeb: { client: OAuthClient; secret: string };
let native: OAuthClient;
let rsWeb: { client: OAuthClient; secret: string };

const WEB_REDIRECT = 'https://app.example.test/callback';
const WEB_POST_LOGOUT = 'https://app.example.test/signed-out';
const SESSION_COOKIE = '__Host-aethirax_session';

beforeAll(async () => {
  h = await startHarness();
  const reg = h.container.oidc.registration;
  const a = await reg.register({
    name: 'Phase 4 Web',
    type: 'confidential_web',
    redirectUris: [WEB_REDIRECT],
    postLogoutRedirectUris: [WEB_POST_LOGOUT],
    backchannelLogoutUri: 'https://app.example.test/backchannel',
  });
  web = { client: a.client, secret: a.clientSecret! };
  const b = await reg.register({ name: 'Phase 4 Other', type: 'confidential_web', redirectUris: ['https://other.example.test/cb'] });
  otherWeb = { client: b.client, secret: b.clientSecret! };
  native = (await reg.register({ name: 'Phase 4 Native', type: 'native', redirectUris: ['http://127.0.0.1/callback', 'com.example.phase4:/cb'] })).client;
  const rs = await reg.register({ name: 'Phase 4 RS256', type: 'confidential_web', redirectUris: ['https://rs.example.test/cb'], backchannelLogoutUri: 'https://rs.example.test/backchannel', idTokenSignedResponseAlg: 'RS256' });
  rsWeb = { client: rs.client, secret: rs.clientSecret! };
});

afterAll(async () => {
  await h.close();
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

interface AuthorizeParams {
  client: OAuthClient;
  redirectUri?: string;
  scope?: string;
  challenge?: string;
  extra?: Record<string, string>;
  omit?: string[];
}

function authorizeUrl(p: AuthorizeParams): string {
  const params: Record<string, string> = {
    response_type: 'code',
    client_id: p.client.clientId,
    redirect_uri: p.redirectUri ?? p.client.redirectUris[0]!,
    scope: p.scope ?? 'openid email profile offline_access',
    state: `st-${randomBytes(6).toString('hex')}`,
    nonce: `n-${randomBytes(6).toString('hex')}`,
    code_challenge: p.challenge ?? pkce().challenge,
    code_challenge_method: 'S256',
    ...p.extra,
  };
  for (const key of p.omit ?? []) delete params[key];
  return `/oauth/authorize?${new URLSearchParams(params)}`;
}

async function authorize(jar: CookieJar, p: AuthorizeParams, headers: Record<string, string> = {}) {
  const res = await h.http('GET', authorizeUrl(p), { jar, origin: null, headers });
  return { res, location: res.headers.get('location') };
}

function interactionIdFrom(location: string): string {
  const url = new URL(location);
  expect(`${url.origin}${url.pathname}`).toBe(`${h.env.PUBLIC_ORIGIN}/login`);
  return url.searchParams.get('interaction')!;
}

async function loginThroughInteraction(jar: CookieJar, location: string, email: string, password = STRONG_PASSWORD): Promise<InteractionResponse> {
  const id = interactionIdFrom(location);
  const view = await h.internal('GET', `/internal/interaction/v1/interactions/${id}`, { jar });
  expect(view.status).toBe(200);
  const ix = view.body as InteractionResponse;
  expect(ix.step.type).toBe('show_login');
  const res = await h.internal('POST', `/internal/interaction/v1/interactions/${id}/login/password`, {
    jar, body: { csrf_token: ix.csrf_token, email, password },
  });
  expect(res.status).toBe(200);
  return res.body as InteractionResponse;
}

function codeFrom(location: string, expectedState?: string): string {
  const url = new URL(location);
  expect(url.searchParams.get('iss')).toBe(h.env.PUBLIC_ORIGIN);
  if (expectedState) expect(url.searchParams.get('state')).toBe(expectedState);
  const code = url.searchParams.get('code');
  if (!code) throw new Error(`no code in ${location}`);
  return code;
}

function basic(clientId: string, secret: string): string {
  return `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`).toString('base64')}`;
}

async function form(path: string, body: Record<string, string>, auth?: string) {
  const res = await fetch(`${h.baseUrl}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...(auth && { authorization: auth }) },
    body: new URLSearchParams(body),
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try { json = text ? JSON.parse(text) as Record<string, unknown> : {}; } catch { /* empty */ }
  return { status: res.status, headers: res.headers, json };
}

const webAuth = (): string => basic(web.client.clientId, web.secret);

async function exchange(code: string, verifier: string, client = web, redirectUri = WEB_REDIRECT) {
  return form('/oauth/token', { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier }, basic(client.client.clientId, client.secret));
}

async function refresh(token: string, auth = webAuth()) {
  return form('/oauth/token', { grant_type: 'refresh_token', refresh_token: token }, auth);
}

/** Signs a fresh user in through the full browser flow and returns the token response. */
async function fullCodeFlow(prefix: string, extra: Record<string, string> = {}) {
  const { email, userId } = await h.createVerifiedUser(prefix);
  const jar = new CookieJar();
  const { verifier, challenge } = pkce();
  const { location } = await authorize(jar, { client: web.client, challenge, extra });
  const done = await loginThroughInteraction(jar, location!, email);
  expect(done.step.type).toBe('redirect');
  const code = codeFrom((done.step as { location: string }).location);
  const tokens = await exchange(code, verifier);
  expect(tokens.status).toBe(200);
  return { jar, email, userId, tokens: tokens.json as Record<string, string> };
}

async function enableTotp(legacyJar: CookieJar): Promise<string> {
  const setup = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar: legacyJar });
  const { secret } = (setup.body as { data: { secret: string } }).data;
  const activate = await h.http('POST', '/api/v1/auth/mfa/totp/activate', { jar: legacyJar, body: { code: h.totpNow(secret) } });
  expect(activate.status).toBe(200);
  return secret;
}

// ---------------------------------------------------------------------------
describe('discovery and JWKS (§8.2, §8.9)', () => {
  test('both well-known documents advertise only the supported surface', async () => {
    for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
      const res = await h.http('GET', path, { origin: null });
      expect(res.status).toBe(200);
      const doc = res.body as Record<string, unknown>;
      expect(doc['issuer']).toBe(h.env.PUBLIC_ORIGIN);
      expect(doc['response_types_supported']).toEqual(['code']);
      expect(doc['code_challenge_methods_supported']).toEqual(['S256']);
      expect(doc['grant_types_supported']).toEqual(['authorization_code', 'refresh_token']);
      expect(doc['id_token_signing_alg_values_supported']).toEqual(['ES256', 'RS256']);
      // client_secret_post is advertised only in conformance mode (never in production).
      expect(doc['token_endpoint_auth_methods_supported']).toEqual(['client_secret_basic', 'none']);
      expect(doc['backchannel_logout_supported']).toBe(true);
      expect(doc['frontchannel_logout_supported']).toBe(false);
    }
  });

  test('/jwks.json is cacheable and exposes only public keys: an ES256 (EC) and an RS256 (RSA) key', async () => {
    const res = await h.http('GET', '/jwks.json', { origin: null });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe(`public, max-age=${h.env.JWKS_CACHE_MAX_AGE}`);
    const { keys } = (typeof res.body === 'string' ? JSON.parse(res.body) : res.body) as { keys: Record<string, unknown>[] };
    expect(new Set(keys.map((k) => k['alg']))).toEqual(new Set(['ES256', 'RS256']));
    for (const key of keys) {
      expect(key['kty']).toBe(key['alg'] === 'ES256' ? 'EC' : 'RSA');
      for (const privateMember of ['d', 'p', 'q', 'dp', 'dq', 'qi']) expect(key[privateMember]).toBeUndefined();
    }
  });

  test('a client registered for RS256 gets RS256 ID tokens; access tokens stay ES256', async () => {
    const { email } = await h.createVerifiedUser('oidc-rs256');
    const jar = new CookieJar();
    const { verifier, challenge } = pkce();
    const { location } = await authorize(jar, { client: rsWeb.client, challenge });
    const done = await loginThroughInteraction(jar, location!, email);
    const code = codeFrom((done.step as { location: string }).location);
    const tokens = await exchange(code, verifier, rsWeb, 'https://rs.example.test/cb');
    expect(tokens.status).toBe(200);
    const idToken = tokens.json['id_token'] as string;
    expect(decodeProtectedHeader(idToken).alg).toBe('RS256');
    expect(decodeProtectedHeader(tokens.json['access_token'] as string).alg).toBe('ES256');
    const jwks = createRemoteJWKSet(new URL(`${h.baseUrl}/jwks.json`));
    const { payload } = await jwtVerify(idToken, jwks, { issuer: h.env.PUBLIC_ORIGIN, audience: rsWeb.client.clientId, algorithms: ['RS256'] });
    expect(payload['email']).toBe(email);
    // An RS256 ID token is accepted as id_token_hint (prompt=none for the same session).
    const hinted = await authorize(jar, { client: rsWeb.client, extra: { prompt: 'none', id_token_hint: idToken } });
    expect(new URL(hinted.location!).searchParams.get('code')).toBeTruthy();
  });
});

describe('confidential client: full code flow (§8.13)', () => {
  test('authorize → interaction → code → token → userinfo → refresh → rotate → revoke', async () => {
    const { tokens, userId, email } = await fullCodeFlow('oidc-web');
    expect(tokens['token_type']).toBe('Bearer');
    expect(tokens['refresh_token']).toBeDefined();

    // Access token: RFC 9068.
    expect(decodeProtectedHeader(tokens['access_token']!).typ).toBe('at+jwt');
    const at = decodeJwt(tokens['access_token']!);
    expect(at.sub).toBe(userId);
    expect(at.aud).toBe(web.client.clientId);
    expect(at['client_id']).toBe(web.client.clientId);
    expect(at['acr']).toBe('urn:aethirax:acr:aal1');
    expect(at['amr']).toEqual(['pwd']);
    expect(typeof at['sid']).toBe('string');
    expect(at['tenant']).toBeUndefined();
    expect((at.exp! - at.iat!)).toBe(900);

    // ID token.
    const id = decodeJwt(tokens['id_token']!);
    expect(id.aud).toBe(web.client.clientId);
    expect(id.sub).toBe(userId);
    expect(id['email']).toBe(email);
    expect(id['email_verified']).toBe(true);
    expect(id['sid']).toBe(at['sid']);
    expect(typeof id['nonce']).toBe('string');
    expect(typeof id['at_hash']).toBe('string');

    // Userinfo.
    const info = await fetch(`${h.baseUrl}/oauth/userinfo`, { headers: { authorization: `Bearer ${tokens['access_token']}` } });
    expect(info.status).toBe(200);
    const claims = await info.json() as Record<string, unknown>;
    expect(claims['sub']).toBe(userId);
    expect(claims['email']).toBe(email);
    expect(claims).toMatchObject({ name: 'Reg Ression', given_name: 'Reg', family_name: 'Ression' });

    // RFC 6750 §2.2: the token may be a form-encoded body parameter, but never in two places.
    const bodyToken = await form('/oauth/userinfo', { access_token: tokens['access_token']! });
    expect(bodyToken.status).toBe(200);
    expect(bodyToken.json['sub']).toBe(userId);
    const both = await form('/oauth/userinfo', { access_token: tokens['access_token']! }, `Bearer ${tokens['access_token']}`);
    expect(both.status).toBe(400);
    expect(both.json['error']).toBe('invalid_request');

    // Refresh → rotation.
    const r1 = await refresh(tokens['refresh_token']!);
    expect(r1.status).toBe(200);
    expect(r1.headers.get('cache-control')).toBe('no-store');
    expect(r1.json['refresh_token']).not.toBe(tokens['refresh_token']);
    expect(decodeJwt(r1.json['id_token'] as string)['nonce']).toBeUndefined();
    const r2 = await refresh(r1.json['refresh_token'] as string);
    expect(r2.status).toBe(200);

    // Revoke the current refresh token: its family is dead.
    const rev = await form('/oauth/revoke', { token: r2.json['refresh_token'] as string, token_type_hint: 'refresh_token' }, webAuth());
    expect(rev.status).toBe(200);
    expect((await refresh(r2.json['refresh_token'] as string)).json['error']).toBe('invalid_grant');

    // Revoke an access token: denylisted, introspection says inactive.
    const accessToken = r2.json['access_token'] as string;
    expect((await form('/oauth/introspect', { token: accessToken }, webAuth())).json['active']).toBe(true);
    await form('/oauth/revoke', { token: accessToken, token_type_hint: 'access_token' }, webAuth());
    expect((await form('/oauth/introspect', { token: accessToken }, webAuth())).json['active']).toBe(false);
  });

  test('client_secret_post and a wrong secret are rejected with invalid_client', async () => {
    const post = await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: 'x', client_id: web.client.clientId, client_secret: web.secret });
    expect(post.status).toBe(401);
    expect(post.json['error']).toBe('invalid_client');
    const wrong = await refresh('x', basic(web.client.clientId, 'not-the-secret'));
    expect(wrong.status).toBe(401);
    expect(wrong.headers.get('www-authenticate')).toContain('Basic');
  });
});

describe('native client: loopback redirect + PKCE (§8.12)', () => {
  test('any loopback port is accepted; no client secret; refresh rotates', async () => {
    const { email } = await h.createVerifiedUser('oidc-native');
    const jar = new CookieJar();
    const { verifier, challenge } = pkce();
    const redirectUri = 'http://127.0.0.1:53127/callback';
    const { location } = await authorize(jar, { client: native, redirectUri, challenge });
    const done = await loginThroughInteraction(jar, location!, email);
    const target = (done.step as { location: string }).location;
    expect(target.startsWith(`${redirectUri}?`)).toBe(true);
    const code = codeFrom(target);

    const tokens = await form('/oauth/token', { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier, client_id: native.clientId });
    expect(tokens.status).toBe(200);
    const rotated = await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: tokens.json['refresh_token'] as string, client_id: native.clientId });
    expect(rotated.status).toBe(200);
    expect(rotated.json['refresh_token']).not.toBe(tokens.json['refresh_token']);

    // A native client must not present a secret.
    const withSecret = await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: 'x' }, basic(native.clientId, 'anything'));
    expect(withSecret.json['error']).toBe('invalid_client');
  });

  test('a loopback redirect with a different path is refused (error page, no redirect)', async () => {
    const { res, location } = await authorize(new CookieJar(), { client: native, redirectUri: 'http://127.0.0.1:53127/other' });
    expect(res.status).toBe(400);
    expect(location).toBeNull();
  });
});

describe('authorization request and code validation (§8.4, §8.5)', () => {
  async function codeFor(prefix: string) {
    const { email } = await h.createVerifiedUser(prefix);
    const jar = new CookieJar();
    const { verifier, challenge } = pkce();
    const { location } = await authorize(jar, { client: web.client, challenge });
    const done = await loginThroughInteraction(jar, location!, email);
    return { jar, verifier, code: codeFrom((done.step as { location: string }).location) };
  }

  test('wrong PKCE verifier is rejected (and the code is burnt)', async () => {
    const { code, verifier } = await codeFor('pkce-wrong');
    const bad = await exchange(code, pkce().verifier);
    expect(bad.json['error']).toBe('invalid_grant');
    expect((await exchange(code, verifier)).json['error']).toBe('invalid_grant');
  });

  test('a reused code is rejected and revokes the tokens it issued', async () => {
    const { code, verifier } = await codeFor('code-reuse');
    const first = await exchange(code, verifier);
    expect(first.status).toBe(200);
    const replay = await exchange(code, verifier);
    expect(replay.json['error']).toBe('invalid_grant');
    expect((await form('/oauth/introspect', { token: first.json['access_token'] as string }, webAuth())).json['active']).toBe(false);
    expect((await refresh(first.json['refresh_token'] as string)).json['error']).toBe('invalid_grant');
  });

  test('an expired code is rejected', async () => {
    const { code, verifier } = await codeFor('code-expired');
    const hash = createHash('sha256').update(code).digest('hex');
    await h.redis.pexpire(`code:${hash}`, 1);
    await Bun.sleep(20);
    expect((await exchange(code, verifier)).json['error']).toBe('invalid_grant');
  });

  test('a mismatched redirect_uri at the token endpoint is rejected', async () => {
    const { code, verifier } = await codeFor('code-redirect');
    const res = await form('/oauth/token', { grant_type: 'authorization_code', code, redirect_uri: `${WEB_REDIRECT}/x`, code_verifier: verifier }, webAuth());
    expect(res.json['error']).toBe('invalid_grant');
  });

  test('missing nonce and plain PKCE are rejected back to the client', async () => {
    const noNonce = await authorize(new CookieJar(), { client: web.client, omit: ['nonce'] });
    expect(new URL(noNonce.location!).searchParams.get('error')).toBe('invalid_request');
    const plain = await authorize(new CookieJar(), { client: web.client, extra: { code_challenge_method: 'plain' } });
    expect(new URL(plain.location!).searchParams.get('error')).toBe('invalid_request');
    const noPkce = await authorize(new CookieJar(), { client: web.client, omit: ['code_challenge'] });
    expect(new URL(noPkce.location!).searchParams.get('error')).toBe('invalid_request');
  });

  test('a non-exact redirect URI never receives a redirect', async () => {
    for (const redirectUri of [`${WEB_REDIRECT}/`, `${WEB_REDIRECT}?x=1`, 'https://evil.example.test/callback', WEB_REDIRECT.toUpperCase()]) {
      const { res, location } = await authorize(new CookieJar(), { client: web.client, redirectUri });
      expect(res.status).toBe(400);
      expect(location).toBeNull();
      expect(res.headers.get('content-type')).toContain('text/html');
      expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    }
    const unknown = await h.http('GET', authorizeUrl({ client: { ...web.client, clientId: 'nope' } }), { origin: null });
    expect(unknown.status).toBe(400);
    expect(unknown.headers.get('location')).toBeNull();
  });
});

describe('refresh token rotation, grace window and reuse (§8.7)', () => {
  test('parallel presentations inside the grace window all receive the same successor', async () => {
    const { tokens } = await fullCodeFlow('grace');
    const results = await Promise.all(Array.from({ length: 5 }, () => refresh(tokens['refresh_token']!)));
    for (const r of results) expect(r.status).toBe(200);
    const successors = new Set(results.map((r) => r.json['refresh_token']));
    expect(successors.size).toBe(1);
    // Exactly one successor was minted.
    const prisma = getPrismaClient();
    const hash = createHash('sha256').update(tokens['refresh_token']!).digest('hex');
    const original = await prisma.oAuthRefreshToken.findUnique({ where: { token_hash: hash } });
    expect(await prisma.oAuthRefreshToken.count({ where: { family_id: original!.family_id } })).toBe(2);
    // The successor still works.
    expect((await refresh([...successors][0] as string)).status).toBe(200);
  });

  test('reuse outside the grace window revokes the family and the grant, audits and notifies', async () => {
    const { tokens, userId, email } = await fullCodeFlow('reuse');
    const r1 = await refresh(tokens['refresh_token']!);
    expect(r1.status).toBe(200);
    const prisma = getPrismaClient();
    const hash = createHash('sha256').update(tokens['refresh_token']!).digest('hex');
    await prisma.oAuthRefreshToken.update({ where: { token_hash: hash }, data: { used_at: new Date(Date.now() - 60_000) } });

    const reuse = await refresh(tokens['refresh_token']!);
    expect(reuse.json['error']).toBe('invalid_grant');
    // The legitimate successor is dead too.
    expect((await refresh(r1.json['refresh_token'] as string)).json['error']).toBe('invalid_grant');
    const row = await prisma.oAuthRefreshToken.findUnique({ where: { token_hash: hash }, include: { grant: true } });
    expect(row!.grant.revoked_at).not.toBeNull();
    expect(row!.grant.revoked_reason).toBe('refresh_token_reuse');
    expect(await prisma.oAuthRefreshToken.count({ where: { family_id: row!.family_id, revoked_at: null } })).toBe(0);
    // Access tokens of the grant stop introspecting as active.
    expect((await form('/oauth/introspect', { token: r1.json['access_token'] as string }, webAuth())).json['active']).toBe(false);

    await Bun.sleep(100);
    const audit = await prisma.auditLog.findFirst({ where: { user_id: userId, event_type: 'security.refresh_token_reuse' } });
    expect(audit?.severity).toBe('critical');
    const notice = await prisma.outboxEvent.findFirst({ where: { to_address: email, template: 'security_notification' }, orderBy: { created_at: 'desc' } });
    expect(JSON.stringify(notice?.payload)).toContain('refresh_token_reuse');
  });

  test('refresh is refused once the user must reset credentials, without rotating the token', async () => {
    const { tokens, userId } = await fullCodeFlow('reset-required');
    await getPrismaClient().user.update({ where: { id: userId }, data: { credential_reset_required: true } });
    expect((await refresh(tokens['refresh_token']!)).json['error']).toBe('invalid_grant');
    // Not rotated: once the flag clears, the same token still works (no reuse alarm).
    await getPrismaClient().user.update({ where: { id: userId }, data: { credential_reset_required: false } });
    expect((await refresh(tokens['refresh_token']!)).status).toBe(200);
  });

  test('a scope beyond the grant is refused before the token rotates', async () => {
    const { tokens } = await fullCodeFlow('narrow-scope');
    const wider = await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: tokens['refresh_token']!, scope: 'openid admin' }, webAuth());
    expect(wider.json['error']).toBe('invalid_scope');
    const narrower = await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: tokens['refresh_token']!, scope: 'openid' }, webAuth());
    expect(narrower.status).toBe(200);
    expect(narrower.json['scope']).toBe('openid');
  });

  test('a refresh token presented by another client is refused without rotating it', async () => {
    const { tokens } = await fullCodeFlow('cross-client');
    const stolen = await refresh(tokens['refresh_token']!, basic(otherWeb.client.clientId, otherWeb.secret));
    expect(stolen.json['error']).toBe('invalid_grant');
    expect((await refresh(tokens['refresh_token']!)).status).toBe(200);
  });
});

describe('introspection (§8.8)', () => {
  test("hides other clients' tokens", async () => {
    const { tokens } = await fullCodeFlow('introspect');
    const own = await form('/oauth/introspect', { token: tokens['access_token']! }, webAuth());
    expect(own.json['active']).toBe(true);
    expect(own.json['client_id']).toBe(web.client.clientId);
    const other = await form('/oauth/introspect', { token: tokens['access_token']! }, basic(otherWeb.client.clientId, otherWeb.secret));
    expect(other.json).toEqual({ active: false });
    const otherRefresh = await form('/oauth/introspect', { token: tokens['refresh_token']!, token_type_hint: 'refresh_token' }, basic(otherWeb.client.clientId, otherWeb.secret));
    expect(otherRefresh.json).toEqual({ active: false });
  });

  test('requires client authentication', async () => {
    const res = await form('/oauth/introspect', { token: 'x' });
    expect(res.status).toBe(401);
  });
});

describe('prompt=none, acr_values and max_age (§8.4, §8.10)', () => {
  test('prompt=none without a session → login_required', async () => {
    const { location } = await authorize(new CookieJar(), { client: web.client, extra: { prompt: 'none' } });
    const url = new URL(location!);
    expect(url.searchParams.get('error')).toBe('login_required');
    expect(url.searchParams.get('iss')).toBe(h.env.PUBLIC_ORIGIN);
  });

  test('prompt=none with a session returns a code silently — also on a cross-site top-level navigation', async () => {
    const { jar } = await fullCodeFlow('silent');
    expect(jar.get(SESSION_COOKIE)).toBeDefined();
    const { location } = await authorize(jar, { client: web.client, extra: { prompt: 'none' } }, { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' });
    expect(new URL(location!).searchParams.get('code')).toBeTruthy();
  });

  test('prompt=none while MFA is still pending (no session yet) → login_required', async () => {
    const { jar: legacy, email } = await h.createVerifiedUser('silent-aal2');
    await enableTotp(legacy);
    // A password-only session (AAL1) exists; AAL2 is requested.
    const jar = new CookieJar();
    const { location } = await authorize(jar, { client: web.client });
    const step = await loginThroughInteraction(jar, location!, email);
    expect(step.step.type).toBe('show_mfa');
    // No session was created (MFA pending): prompt=none → login_required.
    const silent = await authorize(jar, { client: web.client, extra: { prompt: 'none', acr_values: 'urn:aethirax:acr:aal2' } });
    expect(new URL(silent.location!).searchParams.get('error')).toBe('login_required');
  });

  test('prompt=none with an AAL1 session and acr_values=aal2 → interaction_required', async () => {
    const { jar } = await fullCodeFlow('silent-stepup');
    // The user has no factor → unmet; give one via TOTP enrolment through the legacy API.
    const legacy = new CookieJar();
    legacy.set(SESSION_COOKIE, jar.get(SESSION_COOKIE)!);
    await h.http('GET', '/api/v1/auth/csrf', { jar: legacy });
    await enableTotp(legacy);
    const silent = await authorize(legacy, { client: web.client, extra: { prompt: 'none', acr_values: 'urn:aethirax:acr:aal2' } });
    expect(new URL(silent.location!).searchParams.get('error')).toBe('interaction_required');
  });

  test('acr_values=aal2 for a user without a second factor → unmet_authentication_requirements', async () => {
    // Interactive: signing in cannot reach AAL2.
    const { email } = await h.createVerifiedUser('unmet');
    const jar = new CookieJar();
    const { location } = await authorize(jar, { client: web.client, extra: { acr_values: 'urn:aethirax:acr:aal2' } });
    const done = await loginThroughInteraction(jar, location!, email);
    expect(done.step.type).toBe('redirect');
    const url = new URL((done.step as { location: string }).location);
    expect(url.origin + url.pathname).toBe(WEB_REDIRECT);
    expect(url.searchParams.get('error')).toBe('unmet_authentication_requirements');
    expect(url.searchParams.get('code')).toBeNull();

    // No session was created. With an existing AAL1 session: straight back to the client.
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    const { jar: signedIn } = await fullCodeFlow('unmet-session');
    const again = await authorize(signedIn, { client: web.client, extra: { acr_values: 'urn:aethirax:acr:aal2' } });
    expect(new URL(again.location!).searchParams.get('error')).toBe('unmet_authentication_requirements');
    // aal1 is acceptable when listed: a code is issued.
    const either = await authorize(signedIn, { client: web.client, extra: { acr_values: 'urn:aethirax:acr:aal1 urn:aethirax:acr:aal2' } });
    expect(new URL(either.location!).searchParams.get('code')).toBeTruthy();
  });

  test('acr_values=aal2 steps an AAL1 session up in place: same sid, new acr/amr', async () => {
    const { jar: legacy, email } = await h.createVerifiedUser('stepup');
    const jar = new CookieJar();
    const first = await authorize(jar, { client: web.client });
    const firstDone = await loginThroughInteraction(jar, first.location!, email);
    codeFrom((firstDone.step as { location: string }).location);
    const sessionBefore = jar.get(SESSION_COOKIE)!;
    const secret = await enableTotp(legacy);

    const { verifier, challenge } = pkce();
    const stepUp = await authorize(jar, { client: web.client, challenge, extra: { acr_values: 'urn:aethirax:acr:aal2' } });
    const id = interactionIdFrom(stepUp.location!);
    const view = (await h.internal('GET', `/internal/interaction/v1/interactions/${id}`, { jar })).body as InteractionResponse;
    expect(view.step.type).toBe('show_mfa');
    // Wait for the next TOTP window (activation spent the current one).
    await Bun.sleep(((30 - (Math.floor(Date.now() / 1000) % 30)) + 1) * 1000);
    const done = await h.internal('POST', `/internal/interaction/v1/interactions/${id}/mfa`, { jar, body: { csrf_token: view.csrf_token, method: 'totp', code: h.totpNow(secret) } });
    const ix = done.body as InteractionResponse;
    expect(ix.step.type).toBe('redirect');
    const tokens = await exchange(codeFrom((ix.step as { location: string }).location), verifier);
    const id2 = decodeJwt(tokens.json['id_token'] as string);
    expect(id2['acr']).toBe('urn:aethirax:acr:aal2');
    expect(id2['amr']).toEqual(expect.arrayContaining(['pwd', 'otp', 'mfa']));
    // Secret rotated (privilege change), handle kept.
    expect(jar.get(SESSION_COOKIE)).not.toBe(sessionBefore);
    const grants = await getPrismaClient().oAuthGrant.findMany({ where: { client_id: web.client.id, sso_session_handle: id2['sid'] as string } });
    expect(grants.length).toBe(2);
    expect(grants.every((g) => g.revoked_at === null)).toBe(true);
  }, 45_000);

  test('max_age exceeded forces re-authentication and moves auth_time', async () => {
    const { jar, email, tokens } = await fullCodeFlow('max-age');
    const authTime = decodeJwt(tokens['id_token']!)['auth_time'] as number;
    await Bun.sleep(1100);
    const { verifier, challenge } = pkce();
    const { location } = await authorize(jar, { client: web.client, challenge, extra: { max_age: '0' } });
    const done = await loginThroughInteraction(jar, location!, email);
    const again = await exchange(codeFrom((done.step as { location: string }).location), verifier);
    const id = decodeJwt(again.json['id_token'] as string);
    expect(id['auth_time'] as number).toBeGreaterThan(authTime);
    expect(id['sid']).toBe(decodeJwt(tokens['id_token']!)['sid']);
  });
});

describe('signing key rotation (§8.9)', () => {
  test('JWKS publishes next/active/retiring; retiring keys still validate; retired keys disappear', async () => {
    const keys = h.container.oidc.signingKeys;
    const jwks = async (): Promise<string[]> => {
      const res = await h.http('GET', '/jwks.json', { origin: null });
      return ((typeof res.body === 'string' ? JSON.parse(res.body) : res.body) as { keys: { kid: string }[] }).keys.map((k) => k.kid);
    };
    const { tokens } = await fullCodeFlow('rotation');
    const oldKid = decodeProtectedHeader(tokens['access_token']!).kid!;
    const activeRsKid = (await keys.list()).find((k) => k.alg === 'RS256' && k.status === 'active')!.kid;

    const staged = await keys.stageNext();
    expect(staged).toHaveLength(2); // one per algorithm
    expect(await jwks()).toEqual(expect.arrayContaining([oldKid, activeRsKid, ...staged]));

    await keys.promoteNext();
    const after = await fullCodeFlow('rotation-after');
    const nextKid = decodeProtectedHeader(after.tokens['access_token']!).kid!;
    expect(staged).toContain(nextKid);
    const statuses = new Map((await keys.list()).map((k) => [k.kid, k.status]));
    expect(statuses.get(oldKid)).toBe('retiring');
    expect(statuses.get(activeRsKid)).toBe('retiring');
    expect(await jwks()).toEqual(expect.arrayContaining([oldKid, nextKid]));
    // A token signed by the retiring key still validates.
    const info = await fetch(`${h.baseUrl}/oauth/userinfo`, { headers: { authorization: `Bearer ${tokens['access_token']}` } });
    expect(info.status).toBe(200);

    const retired = await keys.retireExpired(new Date(Date.now() + 365 * 24 * 3600 * 1000));
    expect(retired).toEqual(expect.arrayContaining([oldKid, activeRsKid]));
    const published = await jwks();
    expect(published).not.toContain(oldKid);
    expect(published).toEqual(expect.arrayContaining(staged));
  });
});

describe('logout (§8.11)', () => {
  test('a non-registered post_logout_redirect_uri is refused (error page, no redirect)', async () => {
    const res = await h.http('GET', `/oauth/end_session?${new URLSearchParams({ client_id: web.client.clientId, post_logout_redirect_uri: 'https://evil.example.test/' })}`, { origin: null });
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  test('id_token_hint for the current session ends it, revokes the client grant and enqueues a back-channel logout token', async () => {
    const { jar, tokens, userId } = await fullCodeFlow('rp-logout');
    const sid = decodeJwt(tokens['id_token']!)['sid'] as string;
    const res = await h.http('GET', `/oauth/end_session?${new URLSearchParams({
      id_token_hint: tokens['id_token']!, post_logout_redirect_uri: WEB_POST_LOGOUT, state: 'bye',
    })}`, { jar, origin: null });
    expect(res.status).toBe(303);
    expect(res.headers.get('location')).toBe(`${WEB_POST_LOGOUT}?state=bye`);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(await h.container.sessionService.findByHandle(sid)).toBeNull();

    const prisma = getPrismaClient();
    const grants = await prisma.oAuthGrant.findMany({ where: { user_id: userId } });
    expect(grants.every((g) => g.revoked_at !== null)).toBe(true);
    expect((await refresh(tokens['refresh_token']!)).json['error']).toBe('invalid_grant');

    const event = await prisma.outboxEvent.findFirst({ where: { kind: 'backchannel_logout', payload: { path: ['sid'], equals: sid } } });
    expect(event).not.toBeNull();
    const payload = event!.payload as Record<string, string>;
    expect(payload['uri']).toBe('https://app.example.test/backchannel');
    const keyRing = resolveKeyRing({ ringJson: h.env.OUTBOX_PAYLOAD_KEY_RING, currentSecret: h.env.OUTBOX_PAYLOAD_ENCRYPTION_KEY ?? h.env.ENCRYPTION_KEY });
    const logoutToken = await decryptWithKeyRing(payload['logoutTokenEncrypted']!, keyRing);
    expect(decodeProtectedHeader(logoutToken).typ).toBe('logout+jwt');
    const claims = decodeJwt(logoutToken);
    expect(claims.iss).toBe(h.env.PUBLIC_ORIGIN);
    expect(claims.aud).toBe(web.client.clientId);
    expect(claims.sub).toBe(userId);
    expect(claims['sid']).toBe(sid);
    expect(typeof claims.jti).toBe('string');
    expect(claims['events']).toEqual({ 'http://schemas.openid.net/event/backchannel-logout': {} });
    expect(claims['nonce']).toBeUndefined();
    // The raw token never sits in the outbox.
    expect(JSON.stringify(event!.payload)).not.toContain(logoutToken);
  });

  test('without proof the user confirms in the hosted UI; "all apps" revokes every grant under the session', async () => {
    const { jar, tokens, userId } = await fullCodeFlow('rp-confirm');
    const res = await h.http('GET', `/oauth/end_session?client_id=${web.client.clientId}`, { jar, origin: null });
    expect(res.status).toBe(303);
    const location = new URL(res.headers.get('location')!);
    expect(location.pathname).toBe('/logout');
    const id = location.searchParams.get('interaction')!;
    const view = (await h.internal('GET', `/internal/interaction/v1/interactions/${id}`, { jar })).body as InteractionResponse;
    expect(view.step.type).toBe('show_logout_confirmation');
    const confirm = await h.internal('POST', `/internal/interaction/v1/interactions/${id}/logout`, { jar, body: { csrf_token: view.csrf_token, all_apps: true } });
    expect((confirm.body as InteractionResponse).step.type).toBe('redirect');
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    const grants = await getPrismaClient().oAuthGrant.findMany({ where: { user_id: userId } });
    expect(grants.every((g) => g.revoked_at !== null)).toBe(true);
    expect((await refresh(tokens['refresh_token']!)).json['error']).toBe('invalid_grant');
  });

  test('revoking the SSO session (legacy logout-all) revokes the grants created under it', async () => {
    const { jar: legacy, email, userId } = await h.createVerifiedUser('cascade');
    const jar = new CookieJar();
    const { verifier, challenge } = pkce();
    const { location } = await authorize(jar, { client: web.client, challenge });
    const done = await loginThroughInteraction(jar, location!, email);
    const tokens = await exchange(codeFrom((done.step as { location: string }).location), verifier);
    expect(tokens.status).toBe(200);
    const out = await h.http('POST', '/api/v1/auth/logout-all', { jar: legacy });
    expect(out.status).toBe(200);
    const grants = await getPrismaClient().oAuthGrant.findMany({ where: { user_id: userId } });
    expect(grants.length).toBeGreaterThan(0);
    expect(grants.every((g) => g.revoked_at !== null)).toBe(true);
    expect((await refresh(tokens.json['refresh_token'] as string)).json['error']).toBe('invalid_grant');
  });
});

describe('scope handling (OIDC Core §3.1.2.1)', () => {
  test('unsupported or disallowed scope values are ignored; the token response lists what was granted', async () => {
    const { email } = await h.createVerifiedUser('scope-ignore');
    const jar = new CookieJar();
    const { verifier, challenge } = pkce();
    const { location } = await authorize(jar, { client: web.client, challenge, scope: 'openid email phone address made-up-scope' });
    const done = await loginThroughInteraction(jar, location!, email);
    const tokens = await exchange(codeFrom((done.step as { location: string }).location), verifier);
    expect(tokens.status).toBe(200);
    expect(tokens.json['scope']).toBe('openid email');
    expect(decodeJwt(tokens.json['access_token'] as string)['scope']).toBe('openid email');
  });
});
