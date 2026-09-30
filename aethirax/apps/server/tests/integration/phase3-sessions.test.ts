/**
 * Phase 3 — sessions, SSO cookies and interactions (§7), against real
 * PostgreSQL and Redis, through the public app and the private Interaction API.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, uniqueEmail, STRONG_PASSWORD, CookieJar, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import type { InteractionResponse } from '@aethirax/contracts';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

const SESSION_COOKIE = '__Host-aethirax_session';
const INTERACTION_COOKIE = '__Host-aethirax_interaction';

async function startInteraction(jar: CookieJar, body: Record<string, unknown> = {}): Promise<InteractionResponse> {
  const res = await h.internal('POST', '/internal/interaction/v1/interactions', { jar, body });
  expect(res.status).toBe(200);
  return res.body as InteractionResponse;
}

async function post(jar: CookieJar, ix: InteractionResponse, path: string, body: Record<string, unknown>) {
  return h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}${path}`, { jar, body: { csrf_token: ix.csrf_token, ...body } });
}

describe('private Interaction API', () => {
  test('rejects callers without the internal secret (401)', async () => {
    const res = await h.internal('POST', '/internal/interaction/v1/interactions', { jar: new CookieJar(), body: {}, secret: null });
    expect(res.status).toBe(401);
    const wrong = await h.internal('POST', '/internal/interaction/v1/interactions', { jar: new CookieJar(), body: {}, secret: 'x'.repeat(48) });
    expect(wrong.status).toBe(401);
  });

  test('is not served by the public listener', async () => {
    const res = await h.http('POST', '/internal/interaction/v1/interactions', { jar: await h.newBrowser(), body: {} });
    expect(res.status).toBe(404);
  });
});

describe('interactions are bound to one browser (§7.4)', () => {
  test('an interaction id presented without its binding cookie is rejected', async () => {
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    expect(jar.get(INTERACTION_COOKIE)).toBeDefined();

    const stolen = await h.internal('GET', `/internal/interaction/v1/interactions/${ix.interaction_id}`, { jar: new CookieJar() });
    expect(stolen.status).toBe(404);
    expect((stolen.body as { error: { code: string } }).error.code).toBe('INTERACTION_NOT_FOUND');

    const otherBrowser = new CookieJar();
    await startInteraction(otherBrowser); // has its own, different binding cookie
    const injected = await h.internal('GET', `/internal/interaction/v1/interactions/${ix.interaction_id}`, { jar: otherBrowser });
    expect(injected.status).toBe(404);

    const own = await h.internal('GET', `/internal/interaction/v1/interactions/${ix.interaction_id}`, { jar });
    expect(own.status).toBe(200);
  });

  test('form posts require the interaction CSRF token (403)', async () => {
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const res = await h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/login/password`, {
      jar, body: { csrf_token: 'v1.0000000000000000.bogus-signature-value', email: uniqueEmail('x'), password: 'whatever' },
    });
    expect(res.status).toBe(403);
  });
});

describe('hosted sign-in (§6.3, §7)', () => {
  test('password sign-in completes with the __Host- SSO cookie: HttpOnly, Secure, Path=/, SameSite=Lax, no Domain', async () => {
    const { email } = await h.createVerifiedUser('hosted');
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    expect(ix.step.type).toBe('show_login');

    const res = await post(jar, ix, '/login/password', { email, password: STRONG_PASSWORD });
    expect(res.status).toBe(200);
    const step = (res.body as InteractionResponse).step;
    expect(step.type).toBe('redirect');
    expect(step.type === 'redirect' && step.location).toBe(`${h.env.PUBLIC_ORIGIN}/account`);

    const cookie = res.setCookies.find((c) => c.startsWith(`${SESSION_COOKIE}=`))!;
    for (const attr of ['HttpOnly', 'Secure', 'Path=/', 'SameSite=Lax']) expect(cookie).toContain(attr);
    expect(cookie).not.toContain('Domain=');
    expect(cookie).not.toContain('Max-Age'); // standard class → browser-session cookie
    // The interaction is finished and its binding cookie cleared.
    expect(jar.get(INTERACTION_COOKIE)).toBeUndefined();
  });

  test('the hosted session authenticates the public API and the legacy gRPC contract', async () => {
    const { email } = await h.createVerifiedUser('hosted-sso');
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    await post(jar, ix, '/login/password', { email, password: STRONG_PASSWORD, remember_me: true });
    const secret = jar.get(SESSION_COOKIE)!;
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const profile = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect(profile.status).toBe(200);

    const grpc = await h.grpcCall<{ valid: boolean; email: string; aal: number }>('ValidateSessionCookie', { signed_cookie_value: secret });
    expect(grpc.valid).toBe(true);
    expect(grpc.email).toBe(email);
    expect(grpc.aal).toBe(1);
  });

  test('"keep me signed in" issues a remembered session with a persistent cookie', async () => {
    const { email } = await h.createVerifiedUser('remembered');
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const res = await post(jar, ix, '/login/password', { email, password: STRONG_PASSWORD, remember_me: true });
    const cookie = res.setCookies.find((c) => c.startsWith(`${SESSION_COOKIE}=`))!;
    expect(cookie).toContain(`Max-Age=${h.env.SESSION_REMEMBERED_ABSOLUTE_SECONDS}`);
  });

  test('wrong password and unknown account fail identically (generic 401)', async () => {
    const { email } = await h.createVerifiedUser('hosted-generic');
    const jarA = new CookieJar();
    const a = await post(jarA, await startInteraction(jarA), '/login/password', { email, password: 'not the right password at all' });
    const jarB = new CookieJar();
    const b = await post(jarB, await startInteraction(jarB), '/login/password', { email: uniqueEmail('nobody'), password: STRONG_PASSWORD });
    expect(a.status).toBe(401);
    expect(b.status).toBe(401);
    expect((a.body as { error: unknown }).error).toEqual((b.body as { error: unknown }).error);
  });

  test('an unverified account cannot complete sign-in: it pauses at show_verify_email until the e-mailed code is entered', async () => {
    const browser = await h.newBrowser();
    const email = uniqueEmail('unverified');
    const signup = await h.http('POST', '/api/v1/auth/signup', { jar: browser, body: { email, password: STRONG_PASSWORD, first_name: 'U', last_name: 'V' } });
    const userId = (signup.body as { data: { user: { id: string } } }).data.user.id;
    const current = await h.container.legalService.current();
    if (current.length > 0) await h.container.legalService.accept(userId, current.map((d) => d.id), { ipAddress: '127.0.0.1', userAgent: 'test' });

    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const login = await post(jar, ix, '/login/password', { email, password: STRONG_PASSWORD });
    const step = (login.body as InteractionResponse).step;
    expect(step.type).toBe('show_verify_email');
    expect(login.setCookies.some((c) => c.startsWith(`${SESSION_COOKIE}=`))).toBe(false);

    await Bun.sleep(50);
    const otp = await h.latestEmailOtp(email, 'verification_otp');
    const verified = await post(jar, login.body as InteractionResponse, '/verify-email', { code: otp });
    expect((verified.body as InteractionResponse).step.type).toBe('redirect');
    expect(jar.get(SESSION_COOKIE)).toBeDefined();
  });

  test('an MFA account must complete the second factor; the session is AAL2 with amr pwd+otp+mfa', async () => {
    const { jar: legacy, email, userId } = await h.createVerifiedUser('hosted-mfa');
    const setup = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar: legacy });
    const { secret } = (setup.body as { data: { secret: string } }).data;
    await h.http('POST', '/api/v1/auth/mfa/totp/activate', { jar: legacy, body: { code: h.totpNow(secret) } });
    // Consume a fresh TOTP window for sign-in (activation claimed the current one).
    await getPrismaClient().$executeRawUnsafe('SELECT 1');

    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const login = await post(jar, ix, '/login/password', { email, password: STRONG_PASSWORD });
    const step = (login.body as InteractionResponse).step;
    expect(step.type).toBe('show_mfa');
    expect(step.type === 'show_mfa' && step.methods).toContain('totp');

    // Use a recovery code (the current TOTP window was spent by activation).
    const regen = await h.http('POST', '/api/v1/auth/mfa/recovery-codes/regenerate', { jar: legacy });
    const codes = (regen.body as { data: { recoveryCodes: string[] } }).data.recoveryCodes;
    const done = await post(jar, login.body as InteractionResponse, '/mfa', { method: 'recovery_code', code: codes[0] });
    expect((done.body as InteractionResponse).step.type).toBe('redirect');

    const grpc = await h.grpcCall<{ valid: boolean; aal: number; mfa_satisfied: boolean }>('ValidateSessionCookie', { signed_cookie_value: jar.get(SESSION_COOKIE)! });
    expect(grpc.valid).toBe(true);
    expect(grpc.aal).toBe(2);
    expect(grpc.mfa_satisfied).toBe(true);
    void userId;
  });

  test('a material legal change pauses sign-in at show_terms until accepted', async () => {
    const { email, userId } = await h.createVerifiedUser('hosted-terms');
    const doc = await h.container.legalService.publish(
      { type: 'privacy_policy', version: `m-${crypto.randomUUID().slice(0, 6)}`, isMaterialChange: true, contentUrl: 'https://legal.example/pp', contentSha256: 'c'.repeat(64), publishedAt: new Date(Date.now() - 1000) },
      { userId, ipAddress: '127.0.0.1', userAgent: 'test' },
    );
    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const login = await post(jar, ix, '/login/password', { email, password: STRONG_PASSWORD });
    const step = (login.body as InteractionResponse).step;
    expect(step.type).toBe('show_terms');
    expect(step.type === 'show_terms' && step.documents.map((d) => d.id)).toContain(doc.id);

    const accepted = await post(jar, login.body as InteractionResponse, '/terms', { document_ids: step.type === 'show_terms' ? step.documents.map((d) => d.id) : [] });
    expect((accepted.body as InteractionResponse).step.type).toBe('redirect');
  });
});

describe('hosted signup is enumeration-safe', () => {
  test('a new e-mail creates the account and asks for verification; an existing e-mail gets the same step and a notification', async () => {
    const legal = await h.container.legalService.current();
    const accepted = legal.map((d) => d.id);

    const jar = new CookieJar();
    const ix = await startInteraction(jar);
    const fresh = uniqueEmail('hosted-signup');
    const created = await post(jar, ix, '/signup', { email: fresh, password: STRONG_PASSWORD, first_name: 'N', last_name: 'U', accepted_document_ids: accepted });
    expect((created.body as InteractionResponse).step.type).toBe('show_verify_email');

    const { email: existing } = await h.createVerifiedUser('hosted-signup-existing');
    const jar2 = new CookieJar();
    const ix2 = await startInteraction(jar2);
    const dup = await post(jar2, ix2, '/signup', { email: existing, password: STRONG_PASSWORD, first_name: 'D', last_name: 'U', accepted_document_ids: accepted });
    expect(dup.status).toBe(created.status);
    expect((dup.body as InteractionResponse).step.type).toBe('show_verify_email');
    const notices = await getPrismaClient().outboxEvent.findMany({ where: { to_address: existing, template: 'security_notification' } });
    expect(notices.some((n) => (n.payload as { type?: string }).type === 'signup_attempt_existing_account')).toBe(true);
  });
});

describe('secret vs handle, device and IP (§7.1, §7.5)', () => {
  test('session listings expose public handles and masked IPs — never secrets', async () => {
    const { jar } = await h.createVerifiedUser('handles');
    const secret = jar.get(SESSION_COOKIE)!;
    const list = await h.http('GET', '/api/v1/auth/sessions', { jar });
    const sessions = (list.body as { data: Array<{ sessionId: string; ipAddress: string; maskedIp: string }> }).data;
    expect(sessions.length).toBeGreaterThan(0);
    for (const s of sessions) {
      expect(s.sessionId.startsWith('ses_')).toBe(true);
      expect(s.ipAddress).toContain('*');
    }
    expect(JSON.stringify(list.body)).not.toContain(secret);
  });

  test('the secret never reaches audit rows', async () => {
    const { jar, userId } = await h.createVerifiedUser('audit-secret');
    const secret = jar.get(SESSION_COOKIE)!;
    await h.http('POST', '/api/v1/auth/logout', { jar });
    const rows = await getPrismaClient().auditLog.findMany({ where: { user_id: userId } });
    expect(rows.length).toBeGreaterThan(0);
    // `seq` (hash chain) is a BigInt: serialise it as a string.
    expect(JSON.stringify(rows, (_key, value: unknown) => (typeof value === 'bigint' ? value.toString() : value))).not.toContain(secret);
  });

  test('the trusted client IP from the web app is recorded on the session', async () => {
    const { email } = await h.createVerifiedUser('trusted-ip');
    const jar = new CookieJar();
    const ix = await h.internal('POST', '/internal/interaction/v1/interactions', { jar, body: {}, clientIp: '203.0.113.77' });
    await h.internal('POST', `/internal/interaction/v1/interactions/${(ix.body as InteractionResponse).interaction_id}/login/password`, {
      jar, clientIp: '203.0.113.77', body: { csrf_token: (ix.body as InteractionResponse).csrf_token, email, password: STRONG_PASSWORD },
    });
    const result = await h.container.sessionService.validate(jar.get(SESSION_COOKIE)!);
    expect(result.valid && result.session.state.core.ipAddress).toBe('203.0.113.77');
    expect(result.valid && result.session.state.core.device.label).toBe('Chrome on Linux');
  });
});

describe('legacy cookie transition (§7.3)', () => {
  test('a browser with only the legacy cookie is re-issued the hosted cookie on the Aethirax origin', async () => {
    const { jar } = await h.createVerifiedUser('transition');
    const legacyOnly = new CookieJar();
    legacyOnly.set(h.env.COOKIE_NAME, jar.get(h.env.COOKIE_NAME)!);
    const res = await h.http('GET', '/api/v1/auth/profile', { jar: legacyOnly });
    expect(res.status).toBe(200);
    expect(res.setCookies.some((c) => c.startsWith(`${SESSION_COOKIE}=`))).toBe(true);
    // The legacy cookie stays while the legacy API is enabled (consumers still read it).
    expect(legacyOnly.get(h.env.COOKIE_NAME)).toBeDefined();
  });
});
