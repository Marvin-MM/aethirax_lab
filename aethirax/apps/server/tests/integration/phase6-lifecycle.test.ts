/**
 * Phase 6 — account lifecycle (§10.6), end to end against real PostgreSQL and
 * Redis: "this wasn't me", the e-mail revert window, Path B recovery,
 * deletion (soft / restore / hard) and the security notification set.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import type { InteractionResponse } from '@aethirax/contracts';
import { startHarness, uniqueEmail, CookieJar, STRONG_PASSWORD, type Harness, type HttpResponse } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { decryptOutboxSecret } from '../../src/adapters/outbound/notification/outbox-payload-crypto.js';
import { resolveKeyRing, type KeyLike } from '../../src/shared/crypto/key-ring.js';

let h: Harness;
let outboxKey: KeyLike;
const prisma = () => getPrismaClient();

const SESSION_COOKIE = '__Host-aethirax_session';
const IX = '/internal/interaction/v1/interactions';
const NEW_PASSWORD = 'a brand new long passphrase 2026';

beforeAll(async () => {
  h = await startHarness();
  outboxKey = resolveKeyRing({ ringJson: h.env.OUTBOX_PAYLOAD_KEY_RING, currentSecret: h.env.OUTBOX_PAYLOAD_ENCRYPTION_KEY ?? h.env.ENCRYPTION_KEY });
});

afterAll(async () => {
  await h.close();
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
type Json = Record<string, unknown>;

async function notices(to: string, type?: string) {
  const rows = await prisma().outboxEvent.findMany({ where: { to_address: to.toLowerCase(), template: 'security_notification' }, orderBy: { created_at: 'asc' } });
  return rows.filter((r) => !type || (r.payload as Json)['type'] === type);
}

async function codeFrom(row: { payload: unknown }, field: 'reportCodeEncrypted' | 'cancelCodeEncrypted' | 'revertCodeEncrypted'): Promise<string> {
  const value = await decryptOutboxSecret((row.payload as Json)[field], outboxKey);
  if (!value) throw new Error(`no ${field}`);
  return value;
}

async function startIx(jar: CookieJar, body: Json = {}): Promise<InteractionResponse> {
  const res = await h.internal('POST', IX, { jar, body });
  expect(res.status).toBe(200);
  return res.body as InteractionResponse;
}

async function ixPost(jar: CookieJar, ix: InteractionResponse, path: string, body: Json = {}): Promise<HttpResponse> {
  return h.internal('POST', `${IX}/${ix.interaction_id}${path}`, { jar, body: { csrf_token: ix.csrf_token, ...body } });
}

const step = (res: HttpResponse) => (res.body as InteractionResponse).step;

async function hostedPasswordLogin(email: string, password = STRONG_PASSWORD, jar = new CookieJar()) {
  const ix = await startIx(jar);
  const res = await ixPost(jar, ix, '/login/password', { email, password });
  return { jar, ix, res };
}

async function sessionValid(jar: CookieJar): Promise<boolean> {
  const secret = jar.get(SESSION_COOKIE);
  if (!secret) return false;
  return (await h.container.sessionService.validate(secret)).valid;
}

async function user(id: string) {
  return prisma().user.findUnique({ where: { id } });
}

async function setRecoveryEmail(userId: string, email: string) {
  await prisma().userRecoveryEmail.create({ data: { user_id: userId, email, verified_at: new Date() } });
}

// ---------------------------------------------------------------------------
describe('report codes (§10.2)', () => {
  test('every security notification carries a 12-digit report code, encrypted at rest', async () => {
    const { jar, email } = await h.createVerifiedUser('lc-report-code');
    await h.http('POST', '/api/v1/auth/logout-all', { jar });
    const [row] = await notices(email, 'all_sessions_revoked');
    expect(row).toBeDefined();
    expect(JSON.stringify(row!.payload)).not.toMatch(/"reportCode"/);
    expect(await codeFrom(row!, 'reportCodeEncrypted')).toMatch(/^\d{4} \d{4} \d{4}$/);
  });
});

describe('"this wasn\'t me" (§10.2)', () => {
  test('revokes everything, forces a reset, records a report; the code is single use', async () => {
    const { jar: legacy, email, userId } = await h.createVerifiedUser('lc-lockdown');
    const { jar: hosted } = await hostedPasswordLogin(email);
    expect(await sessionValid(hosted)).toBe(true);
    await h.http('POST', '/api/v1/auth/logout-all', { jar: legacy });
    const code = await codeFrom((await notices(email, 'all_sessions_revoked'))[0]!, 'reportCodeEncrypted');
    const { jar: again } = await hostedPasswordLogin(email);

    const wrong = await h.internal('POST', '/internal/interaction/v1/security/report', { body: { email, code: '0000 0000 0000' } });
    expect(wrong.status).toBe(400);
    expect((wrong.body as { error: { code: string } }).error.code).toBe('SECURITY_CODE_INVALID');

    const ok = await h.internal('POST', '/internal/interaction/v1/security/report', { body: { email, code } });
    expect(ok.status).toBe(200);
    expect(await sessionValid(again)).toBe(false);
    expect((await user(userId))!.credential_reset_required).toBe(true);
    expect(await prisma().securityReport.count({ where: { user_id: userId } })).toBe(1);
    await Bun.sleep(50);
    expect(await prisma().auditLog.count({ where: { user_id: userId, event_type: 'security.lockdown', severity: 'critical' } })).toBe(1);
    expect(await prisma().auditLog.count({ where: { user_id: userId, event_type: 'product_event_emitted' } })).toBeGreaterThanOrEqual(1);
    expect(await notices(email, 'security_lockdown')).toHaveLength(1);

    const replay = await h.internal('POST', '/internal/interaction/v1/security/report', { body: { email, code } });
    expect(replay.status).toBe(400);
  });

  test('the next sign-in re-verifies the e-mail, sets a new password and reviews factors before completing', async () => {
    const { jar: legacy, email, userId } = await h.createVerifiedUser('lc-reset');
    await h.http('POST', '/api/v1/auth/logout-all', { jar: legacy });
    const code = await codeFrom((await notices(email, 'all_sessions_revoked'))[0]!, 'reportCodeEncrypted');
    await h.internal('POST', '/internal/interaction/v1/security/report', { body: { email, code } });

    const { jar, res } = await hostedPasswordLogin(email);
    expect(step(res).type).toBe('show_verify_email');
    const otp = await h.latestEmailOtp(email, 'verification_otp');
    const verified = await ixPost(jar, res.body as InteractionResponse, '/verify-email', { code: otp });
    expect(step(verified)).toMatchObject({ type: 'show_password_change', reason: 'credential_reset_required' });

    const reused = await ixPost(jar, verified.body as InteractionResponse, '/password', { new_password: STRONG_PASSWORD });
    expect(reused.status).toBe(400);
    const pw = await ixPost(jar, verified.body as InteractionResponse, '/password', { new_password: NEW_PASSWORD });
    expect(step(pw)).toMatchObject({ type: 'show_factor_review', passkeys: [], totp: false });
    const done = await ixPost(jar, pw.body as InteractionResponse, '/factors/review', {});
    expect(step(done).type).toBe('redirect');
    expect(await sessionValid(jar)).toBe(true);
    expect((await user(userId))!.credential_reset_required).toBe(false);
    expect(await notices(email, 'password_changed')).toHaveLength(1);
  });
});

describe('e-mail change revert window (§10.3)', () => {
  test('the old address can undo a completed change: e-mail restored, everything revoked, reset forced', async () => {
    const { jar, email: oldEmail, userId } = await h.createVerifiedUser('lc-revert');
    const newEmail = uniqueEmail('lc-revert-new');
    const request = await h.http('PATCH', '/api/v1/auth/profile/email', { jar, body: { new_email: newEmail, password: STRONG_PASSWORD } });
    expect(request.status).toBeLessThan(300);
    expect(await notices(oldEmail, 'email_change_requested')).toHaveLength(1);
    const otp = await h.latestEmailOtp(newEmail, 'verification_otp');
    const confirm = await h.http('POST', '/api/v1/auth/profile/email/confirm', { jar, body: { otp } });
    expect(confirm.status).toBe(200);
    expect((await user(userId))!.email).toBe(newEmail);

    const [changed] = await notices(oldEmail, 'email_changed');
    expect(await notices(newEmail, 'email_changed')).toHaveLength(1);
    const revertCode = await codeFrom(changed!, 'revertCodeEncrypted');
    expect(await prisma().emailChangeHistory.count({ where: { user_id: userId, reverted_at: null } })).toBe(1);

    const res = await h.internal('POST', '/internal/interaction/v1/security/email-revert', { body: { email: oldEmail, code: revertCode } });
    expect(res.status).toBe(200);
    const after = (await user(userId))!;
    expect(after.email).toBe(oldEmail);
    expect(after.credential_reset_required).toBe(true);
    expect(await sessionValid(jar)).toBe(false);
    expect(await notices(oldEmail, 'email_change_reverted')).toHaveLength(1);
    // Single use.
    expect((await h.internal('POST', '/internal/interaction/v1/security/email-revert', { body: { email: oldEmail, code: revertCode } })).status).toBe(400);
  });
});

describe('Path B recovery (§10.1)', () => {
  async function startRecovery(email: string) {
    const jar = new CookieJar();
    const ix = await startIx(jar, { purpose: 'recovery' });
    expect(ix.step).toMatchObject({ type: 'show_recovery', stage: 'email' });
    const started = await ixPost(jar, ix, '/recovery/email', { email });
    return { jar, ix, started };
  }

  async function throughVerification(email: string, recoveryEmail: string | null) {
    const { jar, ix, started } = await startRecovery(email);
    expect(step(started)).toMatchObject({ type: 'show_recovery', stage: 'verify_primary' });
    const primary = await ixPost(jar, ix, '/recovery/verify', { code: await h.latestEmailOtp(email, 'verification_otp') });
    if (!recoveryEmail) return { jar, ix, last: primary };
    expect(step(primary)).toMatchObject({ stage: 'verify_recovery_email' });
    const secondary = await ixPost(jar, ix, '/recovery/verify-recovery-email', { code: await h.latestEmailOtp(recoveryEmail, 'verification_otp') });
    return { jar, ix, last: secondary };
  }

  test('an unknown address walks the same steps and never succeeds', async () => {
    const { jar, ix, started } = await startRecovery(uniqueEmail('lc-nobody'));
    expect(step(started)).toMatchObject({ type: 'show_recovery', stage: 'verify_primary' });
    const bad = await ixPost(jar, ix, '/recovery/verify', { code: '123456' });
    expect(bad.status).toBe(400);
    expect((bad.body as { error: { code: string } }).error.code).toBe('OTP_INVALID');
  });

  test('full flow: verify both addresses, wait (notices with cancel codes, changes blocked), then complete', async () => {
    const { jar: legacy, email, userId } = await h.createVerifiedUser('lc-pathb');
    const recoveryEmail = uniqueEmail('lc-pathb-rec');
    await setRecoveryEmail(userId, recoveryEmail);
    // A second factor the user has "lost".
    const setup = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar: legacy });
    const { secret } = (setup.body as { data: { secret: string } }).data;
    expect((await h.http('POST', '/api/v1/auth/mfa/totp/activate', { jar: legacy, body: { code: h.totpNow(secret) } })).status).toBe(200);

    const { last } = await throughVerification(email, recoveryEmail);
    expect(step(last)).toMatchObject({ type: 'show_recovery', stage: 'waiting' });
    const request = await prisma().accountRecoveryRequest.findFirst({ where: { user_id: userId } });
    expect(request).toMatchObject({ status: 'pending_wait', channel: 'recovery_email' });
    const waitDays = (request!.available_at.getTime() - request!.requested_at.getTime()) / 86_400_000;
    expect(Math.round(waitDays)).toBe(h.env.RECOVERY_WAIT_DAYS);
    for (const to of [email, recoveryEmail]) {
      const [started] = await notices(to, 'recovery_started');
      expect(await codeFrom(started!, 'cancelCodeEncrypted')).toMatch(/^\d{4} \d{4} \d{4}$/);
    }

    // Blocked during the wait.
    const blocked = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar: legacy });
    expect(blocked.status).toBe(409);
    expect((blocked.body as { error: { code: string } }).error.code).toBe('ACCOUNT_RECOVERY_PENDING');
    const emailChange = await h.http('PATCH', '/api/v1/auth/profile/email', { jar: legacy, body: { new_email: uniqueEmail('x'), password: STRONG_PASSWORD } });
    expect(emailChange.status).toBe(409);

    // Time travel: halfway, final notice, ready.
    const past = (ms: number) => new Date(Date.now() - ms);
    await prisma().accountRecoveryRequest.update({ where: { id: request!.id }, data: { requested_at: past(6 * 86_400_000), available_at: past(1000) } });
    await h.container.lifecycle.runMaintenance();
    await h.container.lifecycle.runMaintenance(); // idempotent
    expect(await notices(email, 'recovery_halfway')).toHaveLength(1);
    expect(await notices(email, 'recovery_final_notice')).toHaveLength(1);
    expect((await prisma().accountRecoveryRequest.findUnique({ where: { id: request!.id } }))!.status).toBe('ready');

    // Completion: fresh primary code, then a password-only (15+) password.
    const { jar, ix, last: ready } = await throughVerification(email, null);
    expect(step(ready)).toMatchObject({ stage: 'set_password' });
    const short = await ixPost(jar, ix, '/recovery/complete', { new_password: 'short pass 1' });
    expect(short.status).toBe(400);
    const done = await ixPost(jar, ix, '/recovery/complete', { new_password: NEW_PASSWORD });
    expect(step(done).type).toBe('redirect');
    expect((step(done) as { location: string }).location).toContain('/account/security?enroll=second_factor');
    expect(await sessionValid(jar)).toBe(true);
    expect(await sessionValid(legacy)).toBe(false);
    const after = (await user(userId))!;
    expect(after.mfa_enabled).toBe(false);
    expect(await prisma().userMfaFactor.count({ where: { user_id: userId, status: 'active' } })).toBe(0);
    expect(await prisma().userRecoveryCode.count({ where: { user_id: userId } })).toBe(0);
    expect((await prisma().accountRecoveryRequest.findUnique({ where: { id: request!.id } }))!.status).toBe('completed');
    expect(await notices(email, 'recovery_completed')).toHaveLength(1);
    // The new password works; the old one does not.
    expect(step((await hostedPasswordLogin(email, NEW_PASSWORD)).res).type).toBe('redirect');
    expect((await hostedPasswordLogin(email, STRONG_PASSWORD)).res.status).toBe(401);
  });

  test('a cancellation code from a notice cancels the request', async () => {
    const { email, userId } = await h.createVerifiedUser('lc-cancel');
    const recoveryEmail = uniqueEmail('lc-cancel-rec');
    await setRecoveryEmail(userId, recoveryEmail);
    await throughVerification(email, recoveryEmail);
    const cancelCode = await codeFrom((await notices(recoveryEmail, 'recovery_started'))[0]!, 'cancelCodeEncrypted');
    expect((await h.internal('POST', '/internal/interaction/v1/recovery/cancel', { body: { email, code: '1111 2222 3333' } })).status).toBe(400);
    const res = await h.internal('POST', '/internal/interaction/v1/recovery/cancel', { body: { email, code: cancelCode } });
    expect(res.status).toBe(200);
    expect((await prisma().accountRecoveryRequest.findFirst({ where: { user_id: userId } }))!.status).toBe('cancelled');
    expect(await notices(email, 'recovery_cancelled')).toHaveLength(1);
  });

  test('a successful second-factor sign-in auto-cancels a pending request', async () => {
    const { jar: legacy, email, userId } = await h.createVerifiedUser('lc-autocancel');
    const recoveryEmail = uniqueEmail('lc-autocancel-rec');
    await setRecoveryEmail(userId, recoveryEmail);
    const setup = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar: legacy });
    const { secret } = (setup.body as { data: { secret: string } }).data;
    const activated = await h.http('POST', '/api/v1/auth/mfa/totp/activate', { jar: legacy, body: { code: h.totpNow(secret) } });
    const recoveryCodes = (activated.body as { data: { recoveryCodes: string[] } }).data.recoveryCodes;
    await throughVerification(email, recoveryEmail);
    expect((await prisma().accountRecoveryRequest.findFirst({ where: { user_id: userId } }))!.status).toBe('pending_wait');

    const { jar, res } = await hostedPasswordLogin(email);
    expect(step(res).type).toBe('show_mfa');
    const done = await ixPost(jar, res.body as InteractionResponse, '/mfa', { method: 'recovery_code', code: recoveryCodes[0] });
    expect(step(done).type).toBe('redirect');
    expect((await prisma().accountRecoveryRequest.findFirst({ where: { user_id: userId } }))!).toMatchObject({ status: 'cancelled', cancel_reason: 'second_factor_sign_in' });
    expect(await notices(email, 'recovery_cancelled')).toHaveLength(1);
  });

  test('without a recovery e-mail the request goes to the support channel', async () => {
    const { email, userId } = await h.createVerifiedUser('lc-support');
    const { last } = await throughVerification(email, null);
    expect(step(last)).toMatchObject({ type: 'show_recovery', stage: 'support' });
    expect(await prisma().accountRecoveryRequest.findFirst({ where: { user_id: userId } })).toMatchObject({ channel: 'support', status: 'pending_wait' });
    // Support requests never become ready on their own.
    await prisma().accountRecoveryRequest.updateMany({ where: { user_id: userId }, data: { available_at: new Date(Date.now() - 1000) } });
    await h.container.lifecycle.runMaintenance();
    expect((await prisma().accountRecoveryRequest.findFirst({ where: { user_id: userId } }))!.status).toBe('pending_wait');
  });
});

describe('account deletion (§10.4)', () => {
  test('soft delete → restore through a hosted sign-in', async () => {
    const { email, userId } = await h.createVerifiedUser('lc-delete');
    const { jar } = await hostedPasswordLogin(email);
    const security = (await h.internal('GET', '/internal/interaction/v1/account/security', { jar })).body as Json;
    const del = await h.internal('POST', '/internal/interaction/v1/account/delete', { jar, body: { csrf_token: security['csrf_token'] } });
    expect(del.status).toBe(200);
    expect(await sessionValid(jar)).toBe(false);
    const scheduled = (await user(userId))!;
    expect(scheduled.status).toBe('deletion_scheduled');
    expect(scheduled.hard_delete_after!.getTime() - scheduled.deletion_scheduled_at!.getTime()).toBe(30 * 86_400_000);
    expect(await notices(email, 'deletion_scheduled')).toHaveLength(1);

    const legacyJar = await h.newBrowser();
    const legacyLogin = await h.http('POST', '/api/v1/auth/login', { jar: legacyJar, body: { email, password: STRONG_PASSWORD } });
    expect(legacyLogin.status).toBe(403);
    expect((legacyLogin.body as { error: { code: string } }).error.code).toBe('ACCOUNT_DELETION_SCHEDULED');

    const { jar: hosted, res } = await hostedPasswordLogin(email);
    expect(step(res).type).toBe('show_restore_account');
    const restored = await ixPost(hosted, res.body as InteractionResponse, '/restore');
    expect(step(restored).type).toBe('redirect');
    expect((await user(userId))!.status).toBe('active');
    expect(await notices(email, 'account_restored')).toHaveLength(1);
  });

  test('hard delete removes the account, keeps audit history, pseudonymises the subject map, frees the address', async () => {
    const { email, userId } = await h.createVerifiedUser('lc-hard');
    await h.container.lifecycle.deletion.schedule(userId, { ipAddress: '127.0.0.1', userAgent: 'test' });
    await prisma().user.update({ where: { id: userId }, data: { hard_delete_after: new Date(Date.now() - 1000) } });
    await h.container.lifecycle.runMaintenance();
    await h.container.lifecycle.runMaintenance(); // idempotent

    expect(await user(userId)).toBeNull();
    expect(await prisma().auditLog.count({ where: { user_id: userId } })).toBeGreaterThan(0);
    expect(await prisma().auditLog.count({ where: { user_id: userId, event_type: 'account_hard_deleted' } })).toBe(1);
    const subject = await prisma().auditSubjectMap.findUnique({ where: { user_id: userId } });
    expect(subject?.pseudonymized_at).not.toBeNull();
    expect(subject?.display_identifier ?? '').not.toContain(email);

    const again = await h.newBrowser();
    const signup = await h.http('POST', '/api/v1/auth/signup', { jar: again, body: { email, password: STRONG_PASSWORD, first_name: 'Re', last_name: 'Used' } });
    expect(signup.status).toBe(201);
  });
});

describe('security notifications (§10.5)', () => {
  test('each trigger enqueues its notification exactly once', async () => {
    const { jar, email } = await h.createVerifiedUser('lc-notify');
    // The signup session recorded the first device silently. A different
    // device notifies once; signing in again from it does not.
    expect(await notices(email, 'new_sign_in')).toHaveLength(0);
    await hostedPasswordLogin(email);
    expect(await notices(email, 'new_sign_in')).toHaveLength(1);
    await hostedPasswordLogin(email);
    expect(await notices(email, 'new_sign_in')).toHaveLength(1);
    const phone = new CookieJar();
    const phoneIx = await h.internal('POST', IX, { jar: phone, body: {}, userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1' });
    const phoneView = phoneIx.body as InteractionResponse;
    await h.internal('POST', `${IX}/${phoneView.interaction_id}/login/password`, {
      jar: phone,
      body: { csrf_token: phoneView.csrf_token, email, password: STRONG_PASSWORD },
      userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
    });
    const newSignIns = await notices(email, 'new_sign_in');
    expect(newSignIns).toHaveLength(2);
    expect(((newSignIns[1]!.payload as Json)['details'] as Json)['device']).toMatch(/iOS/);

    const change = await h.http('POST', '/api/v1/auth/password-reset/change', { jar, body: { current_password: STRONG_PASSWORD, new_password: NEW_PASSWORD } });
    expect(change.status).toBe(200);
    expect(await notices(email, 'password_changed')).toHaveLength(1);
    await h.http('POST', '/api/v1/auth/logout-all', { jar });
    expect(await notices(email, 'all_sessions_revoked')).toHaveLength(1);
  });
});
