/**
 * Legacy HTTP regression (D12): email/phone verification, password reset and
 * change, profile updates, email change, set-password.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { startHarness, STRONG_PASSWORD, OTHER_STRONG_PASSWORD, uniqueEmail, type Harness, CookieJar } from './harness.js';

let h: Harness;

beforeAll(async () => {
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
});

type Envelope<T = Record<string, unknown>> = { success: boolean; data: T; error?: { code: string; message: string } };

function randomUgPhone(): string {
  return `+2567${String(Math.floor(Math.random() * 1e8)).padStart(8, '0')}`;
}

describe('legacy email verification', () => {
  test('send → 200, confirm with the e-mailed code → 200, profile shows verified', async () => {
    const jar = await h.newBrowser();
    const email = uniqueEmail('verify');
    await h.http('POST', '/api/v1/auth/signup', { jar, body: { email, password: STRONG_PASSWORD, first_name: 'V', last_name: 'E' } });
    // Signup sends its own code asynchronously; wait for it so the resend
    // below is unambiguously the newest code.
    const signupOtp = await h.latestEmailOtp(email, 'verification_otp');

    const send = await h.http('POST', '/api/v1/auth/verify-email/send', { jar });
    expect(send.status).toBe(200);

    let otp = await h.latestEmailOtp(email, 'verification_otp');
    for (let i = 0; i < 50 && otp === signupOtp; i++) {
      await Bun.sleep(20);
      otp = await h.latestEmailOtp(email, 'verification_otp');
    }
    const bad = await h.http('POST', '/api/v1/auth/verify-email/confirm', { jar, body: { otp: otp === '000000' ? '111111' : '000000' } });
    expect(bad.status).toBeGreaterThanOrEqual(400);

    const confirm = await h.http('POST', '/api/v1/auth/verify-email/confirm', { jar, body: { otp } });
    expect(confirm.status).toBe(200);

    const profile = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect((profile.body as Envelope)['data']['emailVerified']).toBe(true);
  });

  test('verify-email endpoints require a session → 401', async () => {
    const res = await h.http('POST', '/api/v1/auth/verify-email/send', { jar: await h.newBrowser() });
    expect(res.status).toBe(401);
  });
});

describe('legacy phone verification', () => {
  test('PATCH /profile/phone sends an SMS; /verify-phone/confirm applies the number', async () => {
    const { jar } = await h.createVerifiedUser('phone');
    const phone = randomUgPhone();
    const res = await h.http('PATCH', '/api/v1/auth/profile/phone', { jar, body: { phone_number: phone } });
    expect(res.status).toBe(200);
    const sms = h.sms.filter((m) => m.phoneNumber.replace(/\s/g, '') === phone).at(-1);
    expect(sms).toBeDefined();

    const confirm = await h.http('POST', '/api/v1/auth/verify-phone/confirm', { jar, body: { otp: sms!.otp } });
    expect(confirm.status).toBe(200);
    const profile = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect((profile.body as Envelope).data['phoneVerified']).toBe(true);
  });

  test('POST /verify-phone/send with a number → 200', async () => {
    const { jar } = await h.createVerifiedUser('phonesend');
    const res = await h.http('POST', '/api/v1/auth/verify-phone/send', { jar, body: { phone_number: randomUgPhone() } });
    expect(res.status).toBe(200);
  });
});

describe('legacy password reset and change', () => {
  test('reset request is generic for unknown accounts → 200', async () => {
    const res = await h.http('POST', '/api/v1/auth/password-reset/request', { jar: await h.newBrowser(), body: { email: uniqueEmail('ghost') } });
    expect(res.status).toBe(200);
  });

  test('reset request → e-mailed code → confirm → login with the new password', async () => {
    const { email } = await h.createVerifiedUser('reset');
    const req = await h.http('POST', '/api/v1/auth/password-reset/request', { jar: await h.newBrowser(), body: { email } });
    expect(req.status).toBe(200);
    const otp = await h.latestEmailOtp(email, 'password_reset_otp');

    const confirm = await h.http('POST', '/api/v1/auth/password-reset/confirm', {
      jar: await h.newBrowser(), body: { email, otp, new_password: OTHER_STRONG_PASSWORD },
    });
    expect(confirm.status).toBe(200);

    const oldLogin = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email, password: STRONG_PASSWORD } });
    expect(oldLogin.status).toBe(401);
    const newLogin = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email, password: OTHER_STRONG_PASSWORD } });
    expect(newLogin.status).toBe(200);
  });

  test('POST /password-reset/change within the step-up window → 200 and the old password stops working', async () => {
    // A fresh signup counts as a step-up. The stale-step-up guard itself is
    // covered by the unit suite.
    const { jar, email } = await h.createVerifiedUser('change');
    const res = await h.http('POST', '/api/v1/auth/password-reset/change', {
      jar, body: { current_password: STRONG_PASSWORD, new_password: OTHER_STRONG_PASSWORD },
    });
    expect(res.status).toBe(200);
    // The route re-issues a session cookie; the old password no longer works.
    const oldLogin = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email, password: STRONG_PASSWORD } });
    expect(oldLogin.status).toBe(401);
    const profile = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect(profile.status).toBe(200);
  });

  test('POST /password/set on an account that already has a password → 409 CONFLICT', async () => {
    const { jar } = await h.createVerifiedUser('setpw');
    const res = await h.http('POST', '/api/v1/auth/password/set', { jar, body: { new_password: OTHER_STRONG_PASSWORD } });
    expect(res.status).toBe(409);
    expect((res.body as Envelope).error?.code).toBe('CONFLICT');
  });
});

describe('legacy profile and email change', () => {
  test('PATCH /profile updates names → 200 with the updated profile', async () => {
    const { jar } = await h.createVerifiedUser('profile');
    const res = await h.http('PATCH', '/api/v1/auth/profile', { jar, body: { first_name: 'Grace', last_name: 'Hopper' } });
    expect(res.status).toBe(200);
    const data = (res.body as Envelope).data;
    expect(data['firstName']).toBe('Grace');
    expect(data['lastName']).toBe('Hopper');
  });

  test('PATCH /profile/email → code to the new address → confirm → email changed', async () => {
    const { jar } = await h.createVerifiedUser('emailchange');
    const newEmail = uniqueEmail('emailchange-new');
    const req = await h.http('PATCH', '/api/v1/auth/profile/email', { jar, body: { new_email: newEmail, password: STRONG_PASSWORD } });
    expect(req.status).toBe(200);

    const otp = await h.latestEmailOtp(newEmail, 'verification_otp');
    const confirm = await h.http('POST', '/api/v1/auth/profile/email/confirm', { jar, body: { otp } });
    expect(confirm.status).toBe(200);

    const profile = await h.http('GET', '/api/v1/auth/profile', { jar });
    expect(profile.status).toBe(200);
    expect((profile.body as Envelope).data['email']).toBe(newEmail);
  });

  test('profile routes require a session → 401', async () => {
    const res = await h.http('PATCH', '/api/v1/auth/profile', { jar: new CookieJar(), body: { first_name: 'X' } });
    expect([401, 403]).toContain(res.status);
  });
});
