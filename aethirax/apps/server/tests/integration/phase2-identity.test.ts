/**
 * Phase 2 — identity model and credential hardening, against real
 * PostgreSQL and Redis.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, uniqueEmail, STRONG_PASSWORD, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { bootstrapStaffAdmins } from '../../src/contexts/identity/application/staff-admin-bootstrap.js';

let h: Harness;
const ctx = { ipAddress: '203.0.113.9', userAgent: 'phase2-test' };

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

async function securityNotifications(to: string, type: string): Promise<number> {
  const rows = await getPrismaClient().emailOutbox.findMany({ where: { to_address: to, template: 'security_notification' } });
  return rows.filter((r) => (r.payload as { type?: string }).type === type).length;
}

describe('recovery e-mail (§6.4)', () => {
  test('request → code to the NEW address → confirm; primary is notified at each step; active value untouched until verified', async () => {
    const { userId, email } = await h.createVerifiedUser('recovery');
    const service = h.container.recoveryEmailService;
    const recovery = uniqueEmail('recovery-addr');

    await service.requestChange(userId, recovery, ctx);
    const pending = await service.get(userId);
    expect(pending.email).toBeNull();
    expect(pending.pendingEmail).not.toBeNull();
    expect(pending.pendingEmail).not.toBe(recovery); // masked
    expect(await securityNotifications(email, 'recovery_email_change_requested')).toBe(1);

    const otp = await h.latestEmailOtp(recovery, 'verification_otp');
    await service.confirmChange(userId, otp, ctx);
    const active = await service.get(userId);
    expect(active.email).toBe(recovery);
    expect(active.verified).toBe(true);
    expect(active.pendingEmail).toBeNull();
    expect(await securityNotifications(email, 'recovery_email_changed')).toBe(1);

    await service.remove(userId, ctx);
    expect((await service.get(userId)).email).toBeNull();
    expect(await securityNotifications(email, 'recovery_email_removed')).toBe(1);
  });

  test('the recovery address must differ from the primary address', async () => {
    const { userId, email } = await h.createVerifiedUser('recovery-same');
    await expect(h.container.recoveryEmailService.requestChange(userId, email.toUpperCase(), ctx))
      .rejects.toMatchObject({ code: 'RECOVERY_EMAIL_SAME_AS_PRIMARY' });
  });

  test('a wrong code does not activate the pending address', async () => {
    const { userId } = await h.createVerifiedUser('recovery-wrong');
    const recovery = uniqueEmail('recovery-wrong-addr');
    await h.container.recoveryEmailService.requestChange(userId, recovery, ctx);
    const otp = await h.latestEmailOtp(recovery, 'verification_otp');
    await expect(h.container.recoveryEmailService.confirmChange(userId, otp === '000000' ? '111111' : '000000', ctx)).rejects.toThrow();
    expect((await h.container.recoveryEmailService.get(userId)).email).toBeNull();
  });
});

describe('legal documents (§6.5)', () => {
  test('publish → required → accept → no longer required; acceptances are append-only', async () => {
    const legal = h.container.legalService;
    const { userId } = await h.createVerifiedUser('legal');
    const version = `v-${crypto.randomUUID().slice(0, 8)}`;
    const doc = await legal.publish(
      { type: 'terms_of_service', version, isMaterialChange: true, contentUrl: 'https://legal.example/tos', contentSha256: 'b'.repeat(64), publishedAt: new Date(Date.now() - 1000) },
      { userId, ...ctx },
    );

    expect((await legal.required(userId)).map((d) => d.id)).toContain(doc.id);
    await legal.accept(userId, [doc.id], ctx);
    expect((await legal.required(userId)).map((d) => d.id)).not.toContain(doc.id);

    const prisma = getPrismaClient();
    await expect(Promise.resolve(prisma.$executeRawUnsafe('DELETE FROM terms_acceptances WHERE user_id = $1::uuid', userId))).rejects.toThrow(/append-only/);
  });

  test('only the current version can be accepted', async () => {
    const { userId } = await h.createVerifiedUser('legal-old');
    await expect(h.container.legalService.accept(userId, [crypto.randomUUID()], ctx)).rejects.toMatchObject({ code: 'LEGAL_DOCUMENT_NOT_CURRENT' });
  });
});

describe('last second factor removal (§6.1)', () => {
  test('with an 8-character password and TOTP as the only factor, disabling TOTP is refused (409 PASSWORD_CHANGE_REQUIRED)', async () => {
    const { jar } = await h.createVerifiedUser('lastfactor');
    const setup = await h.http('POST', '/api/v1/auth/mfa/totp/setup', { jar });
    const { secret } = (setup.body as { data: { secret: string } }).data;
    const activate = await h.http('POST', '/api/v1/auth/mfa/totp/activate', { jar, body: { code: h.totpNow(secret) } });
    expect(activate.status).toBe(200);
    const recoveryCodes = (activate.body as { data: { recoveryCodes: string[] } }).data.recoveryCodes;

    // With TOTP active, an 8-character password is acceptable.
    const change = await h.http('POST', '/api/v1/auth/password-reset/change', { jar, body: { current_password: STRONG_PASSWORD, new_password: 'eightchr' } });
    expect(change.status).toBe(200);

    // The password change issued a new session: step up again before the
    // sensitive removal (a recovery code, since this TOTP window is spent).
    const stepUp = await h.http('POST', '/api/v1/auth/step-up', { jar, body: { password: 'eightchr', mfa_code: recoveryCodes[0] } });
    expect(stepUp.status).toBe(200);

    const disable = await h.http('POST', '/api/v1/auth/mfa/disable', { jar });
    expect(disable.status).toBe(409);
    expect((disable.body as { error: { code: string } }).error.code).toBe('PASSWORD_CHANGE_REQUIRED');

    // After switching to a compliant password, removal is allowed.
    const compliant = await h.http('POST', '/api/v1/auth/password-reset/change', { jar, body: { current_password: 'eightchr', new_password: STRONG_PASSWORD } });
    expect(compliant.status).toBe(200);
    expect((await h.http('POST', '/api/v1/auth/step-up', { jar, body: { password: STRONG_PASSWORD, mfa_code: recoveryCodes[1] } })).status).toBe(200);
    expect((await h.http('POST', '/api/v1/auth/mfa/disable', { jar })).status).toBe(200);
  });
});

describe('staff administrators', () => {
  test('bootstrap promotes allowlisted users once (promote-only, audited)', async () => {
    const { email, userId } = await h.createVerifiedUser('staff');
    const promoted = await bootstrapStaffAdmins(h.container.staffAdminRepo, h.container.auditRepo, { emails: [email], userIds: [] });
    expect(promoted).toBe(1);
    expect(await bootstrapStaffAdmins(h.container.staffAdminRepo, h.container.auditRepo, { emails: [email], userIds: [] })).toBe(0);
    const row = await getPrismaClient().user.findUniqueOrThrow({ where: { id: userId } });
    expect(row.is_staff_admin).toBe(true);
    const audit = await getPrismaClient().auditLog.findFirst({ where: { user_id: userId, event_type: 'staff_admin_granted' } });
    expect(audit?.actor_type).toBe('system');
  });
});
