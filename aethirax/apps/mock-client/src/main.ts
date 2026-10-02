/**
 * TEST FIXTURE — never deployed.
 *
 * 1. A tiny confidential "product" (BFF) that integrates with Aethirax
 *    exactly as the integration guide describes: Authorization Code + PKCE
 *    with state and nonce, ID-token validation through the JWKS, tokens kept
 *    server-side, Account API calls, refresh rotation, RP-initiated logout and
 *    back-channel logout.
 * 2. A mail sink that accepts Resend API calls, so end-to-end tests can read
 *    the codes Aethirax e-mails.
 *
 * Configuration: MOCK_CLIENT_PORT, MAIL_SINK_PORT, E2E_STATE_FILE (client
 * credentials written by apps/server/scripts/prepare-e2e.ts).
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';

interface State {
  clientId: string;
  clientSecret: string;
  issuer: string;
  accountApi: string | null;
}

const state = JSON.parse(readFileSync(process.env['E2E_STATE_FILE'] ?? '', 'utf8')) as State;
const port = Number(process.env['MOCK_CLIENT_PORT'] ?? 4100);
const mailPort = Number(process.env['MAIL_SINK_PORT'] ?? 4200);
const origin = process.env['MOCK_CLIENT_ORIGIN'] ?? `http://localhost:${port}`;
/**
 * Server-to-server base URL of the issuer (token, JWKS, Account API). In a
 * container network it differs from the browser-facing issuer; tokens are
 * still validated against `state.issuer`.
 */
const backchannelBase = (process.env['ISSUER_INTERNAL_URL'] ?? state.issuer).replace(/\/$/, '');
const internal = (url: string): string => url.replace(state.issuer, backchannelBase);
const jwks = createRemoteJWKSet(new URL(`${backchannelBase}/jwks.json`));
const basic = `Basic ${Buffer.from(`${encodeURIComponent(state.clientId)}:${encodeURIComponent(state.clientSecret)}`).toString('base64')}`;

// ---------------------------------------------------------------------------
// Server-side state (tokens never reach the browser)
// ---------------------------------------------------------------------------
interface Pending { state: string; nonce: string; verifier: string; createdAt: number }
interface Session {
  sub: string;
  email: string | null;
  name: string | null;
  sid: string;
  acr: string;
  amr: string[];
  accessToken: string;
  refreshToken: string | null;
  idToken: string;
  endedByBackchannel: boolean;
}

const pending = new Map<string, Pending>();
const sessions = new Map<string, Session>();
const backchannelEvents: { sub: string; sid: string; receivedAt: string }[] = [];

const b64url = (buf: Buffer): string => buf.toString('base64url');
const random = (): string => b64url(randomBytes(32));
const escape = (s: string): string => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

function cookie(request: Request, name: string): string | null {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

function page(title: string, body: string, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escape(title)}</title></head><body><main><h1>${escape(title)}</h1>${body}</main></body></html>`, {
    status,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  });
}

function currentSession(request: Request): Session | null {
  const id = cookie(request, 'mock_sid');
  const session = id ? sessions.get(id) : undefined;
  return session && !session.endedByBackchannel ? session : null;
}

async function tokenRequest(form: Record<string, string>): Promise<Record<string, unknown>> {
  const res = await fetch(`${backchannelBase}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: basic },
    body: new URLSearchParams(form),
  });
  const json = (await res.json()) as Record<string, unknown>;
  if (!res.ok) throw new Error(`token endpoint: ${String(json['error'])}`);
  return json;
}

// ---------------------------------------------------------------------------
// Product routes
// ---------------------------------------------------------------------------
async function login(url: URL): Promise<Response> {
  const tx = random();
  const p: Pending = { state: random(), nonce: random(), verifier: random(), createdAt: Date.now() };
  pending.set(tx, p);
  const authorize = new URL(`${state.issuer}/oauth/authorize`);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: state.clientId,
    redirect_uri: `${origin}/callback`,
    scope: url.searchParams.get('scope') ?? 'openid profile email offline_access account:sessions.read account:sessions.revoke',
    state: p.state,
    nonce: p.nonce,
    code_challenge: b64url(createHash('sha256').update(p.verifier).digest()),
    code_challenge_method: 'S256',
    ...(state.accountApi && { resource: state.accountApi }),
    ...(url.searchParams.get('acr') && { acr_values: url.searchParams.get('acr')! }),
    ...(url.searchParams.get('prompt') && { prompt: url.searchParams.get('prompt')! }),
    ...(url.searchParams.get('max_age') && { max_age: url.searchParams.get('max_age')! }),
  }).toString();
  return new Response(null, { status: 302, headers: { Location: authorize.toString(), 'Set-Cookie': `mock_tx=${tx}; HttpOnly; Path=/; SameSite=Lax; Max-Age=600` } });
}

async function callback(request: Request, url: URL): Promise<Response> {
  const tx = cookie(request, 'mock_tx');
  const p = tx ? pending.get(tx) : undefined;
  if (tx) pending.delete(tx);
  if (url.searchParams.get('error')) return page('Sign-in failed', `<p id="error">${escape(url.searchParams.get('error')!)}</p>`, 400);
  if (!p || url.searchParams.get('state') !== p.state) return page('Sign-in failed', '<p id="error">state mismatch</p>', 400);
  // RFC 9207: the issuer that answered is the one we asked.
  if (url.searchParams.get('iss') !== state.issuer) return page('Sign-in failed', '<p id="error">issuer mismatch</p>', 400);

  const tokens = await tokenRequest({ grant_type: 'authorization_code', code: url.searchParams.get('code') ?? '', redirect_uri: `${origin}/callback`, code_verifier: p.verifier });
  const { payload } = await jwtVerify(String(tokens['id_token']), jwks, { issuer: state.issuer, audience: state.clientId, clockTolerance: 60 });
  if (payload['nonce'] !== p.nonce) return page('Sign-in failed', '<p id="error">nonce mismatch</p>', 400);

  const id = random();
  sessions.set(id, {
    sub: String(payload.sub),
    email: typeof payload['email'] === 'string' ? payload['email'] : null,
    name: typeof payload['name'] === 'string' ? payload['name'] : null,
    sid: String(payload['sid'] ?? ''),
    acr: String(payload['acr'] ?? ''),
    amr: Array.isArray(payload['amr']) ? (payload['amr'] as string[]) : [],
    accessToken: String(tokens['access_token']),
    refreshToken: typeof tokens['refresh_token'] === 'string' ? tokens['refresh_token'] : null,
    idToken: String(tokens['id_token']),
    endedByBackchannel: false,
  });
  return new Response(null, { status: 303, headers: { Location: '/', 'Set-Cookie': `mock_sid=${id}; HttpOnly; Path=/; SameSite=Lax` } });
}

function home(request: Request): Response {
  const s = currentSession(request);
  if (!s) return page('Mock Shop', '<p id="status">Signed out</p><p><a id="sign-in" href="/login">Sign in with Aethirax</a></p>');
  return page('Mock Shop', `
    <p id="status">Signed in</p>
    <dl>
      <dt>Subject</dt><dd id="sub">${escape(s.sub)}</dd>
      <dt>E-mail</dt><dd id="email">${escape(s.email ?? '')}</dd>
      <dt>ACR</dt><dd id="acr">${escape(s.acr)}</dd>
      <dt>AMR</dt><dd id="amr">${escape(s.amr.join(' '))}</dd>
      <dt>Session ID (sid)</dt><dd id="sid">${escape(s.sid)}</dd>
    </dl>
    <p><a id="sessions" href="/account-sessions">My Aethirax sessions</a></p>
    <p><a id="refresh" href="/refresh">Refresh tokens</a></p>
    <p><a id="step-up" href="/login?acr=urn:aethirax:acr:aal2">Step up (two-step verification)</a></p>
    <p><a id="sign-out" href="/logout">Sign out</a></p>`);
}

async function accountSessions(request: Request): Promise<Response> {
  const s = currentSession(request);
  if (!s || !state.accountApi) return page('Not signed in', '', 401);
  const res = await fetch(internal(`${state.accountApi}/sessions`), { headers: { Authorization: `Bearer ${s.accessToken}` } });
  if (!res.ok) return page('Account API error', `<p id="error">${res.status} ${escape(res.headers.get('www-authenticate') ?? '')}</p>`, 502);
  const body = (await res.json()) as { sessions: { handle: string; is_current: boolean; device: string }[] };
  const items = body.sessions.map((x) => `<li data-handle="${escape(x.handle)}" data-current="${x.is_current}">${escape(x.device)}${x.is_current ? ' (this session)' : ''}</li>`).join('');
  return page('Sessions', `<ul id="session-list">${items}</ul><p id="session-count">${body.sessions.length}</p>`);
}

async function refresh(request: Request): Promise<Response> {
  const s = currentSession(request);
  if (!s?.refreshToken) return page('Not signed in', '', 401);
  try {
    const tokens = await tokenRequest({ grant_type: 'refresh_token', refresh_token: s.refreshToken });
    s.accessToken = String(tokens['access_token']);
    s.refreshToken = typeof tokens['refresh_token'] === 'string' ? tokens['refresh_token'] : s.refreshToken;
    return page('Refreshed', '<p id="status">Tokens refreshed</p>');
  } catch (err) {
    return page('Refresh failed', `<p id="error">${escape(err instanceof Error ? err.message : 'error')}</p>`, 400);
  }
}

function logout(request: Request): Response {
  const id = cookie(request, 'mock_sid');
  const s = id ? sessions.get(id) : undefined;
  if (id) sessions.delete(id);
  const end = new URL(`${state.issuer}/oauth/end_session`);
  end.search = new URLSearchParams({
    ...(s && { id_token_hint: s.idToken }),
    client_id: state.clientId,
    post_logout_redirect_uri: `${origin}/logged-out`,
    state: random(),
  }).toString();
  return new Response(null, { status: 302, headers: { Location: end.toString(), 'Set-Cookie': 'mock_sid=; HttpOnly; Path=/; Max-Age=0' } });
}

/** OIDC Back-Channel Logout 1.0: verify the logout token, then end the matching sessions. */
async function backchannelLogout(request: Request): Promise<Response> {
  const form = new URLSearchParams(await request.text());
  const token = form.get('logout_token');
  if (!token) return new Response('missing logout_token', { status: 400 });
  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(token, jwks, { issuer: state.issuer, audience: state.clientId, typ: 'logout+jwt', clockTolerance: 60, maxTokenAge: '5m' }));
  } catch {
    return new Response('invalid logout_token', { status: 400 });
  }
  const events = payload['events'] as Record<string, unknown> | undefined;
  if (!events?.['http://schemas.openid.net/event/backchannel-logout'] || 'nonce' in payload) return new Response('invalid logout_token', { status: 400 });
  const sid = typeof payload['sid'] === 'string' ? payload['sid'] : '';
  for (const s of sessions.values()) {
    if ((sid && s.sid === sid) || (!sid && s.sub === payload.sub)) s.endedByBackchannel = true;
  }
  backchannelEvents.push({ sub: String(payload.sub ?? ''), sid, receivedAt: new Date().toISOString() });
  return new Response(null, { status: 200, headers: { 'Cache-Control': 'no-store' } });
}

Bun.serve({
  port,
  hostname: '0.0.0.0',
  async fetch(request) {
    const url = new URL(request.url);
    switch (`${request.method} ${url.pathname}`) {
      case 'GET /': return home(request);
      case 'GET /login': return login(url);
      case 'GET /callback': return callback(request, url);
      case 'GET /account-sessions': return accountSessions(request);
      case 'GET /refresh': return refresh(request);
      case 'GET /logout': return logout(request);
      case 'GET /logged-out': return page('Signed out of Mock Shop', '<p id="status">Signed out</p>');
      case 'POST /backchannel-logout': return backchannelLogout(request);
      // Test observation only.
      case 'GET /test/backchannel-events': return Response.json(backchannelEvents);
      case 'GET /healthz': return new Response('ok');
      default: return page('Not found', '', 404);
    }
  },
});

// ---------------------------------------------------------------------------
// Mail sink (Resend API stand-in)
// ---------------------------------------------------------------------------
interface Mail { id: string; to: string[]; subject: string; text: string; html: string; receivedAt: string }
const mailbox: Mail[] = [];
const resendKey = process.env['RESEND_API_KEY'] ?? '';

function authorized(request: Request): boolean {
  const presented = Buffer.from(request.headers.get('authorization') ?? '');
  const expected = Buffer.from(`Bearer ${resendKey}`);
  return presented.length === expected.length && timingSafeEqual(presented, expected);
}

Bun.serve({
  port: mailPort,
  // Loopback unless a container network needs it (MAIL_SINK_HOST=0.0.0.0).
  hostname: process.env['MAIL_SINK_HOST'] ?? '127.0.0.1',
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === 'POST' && url.pathname === '/emails') {
      if (!authorized(request)) return Response.json({ message: 'unauthorized' }, { status: 401 });
      const body = (await request.json()) as { to: string[]; subject: string; text: string; html: string };
      const mail: Mail = { id: crypto.randomUUID(), to: body.to.map((t) => t.toLowerCase()), subject: body.subject, text: body.text, html: body.html, receivedAt: new Date().toISOString() };
      mailbox.push(mail);
      return Response.json({ id: mail.id });
    }
    if (request.method === 'GET' && url.pathname === '/messages') {
      const to = (url.searchParams.get('to') ?? '').toLowerCase();
      return Response.json(mailbox.filter((m) => m.to.includes(to)).map(({ html: _html, ...m }) => m));
    }
    if (url.pathname === '/healthz') return new Response('ok');
    return new Response('not found', { status: 404 });
  },
});

console.log(`[mock-client] product on :${port}, mail sink on :${mailPort}`);
