import { describe, expect, test } from 'bun:test';
import { computeAssurance, ACR_AAL1, ACR_AAL2, acrSatisfies, type AuthenticationEvent } from '../../../src/contexts/credential/domain/assurance.js';
import { AuthenticationContext } from '../../../src/contexts/credential/domain/authentication-context.js';

const pwd: AuthenticationEvent = { method: 'password' };
const fed: AuthenticationEvent = { method: 'federated', provider: 'google' };
const totp: AuthenticationEvent = { method: 'totp' };
const rc: AuthenticationEvent = { method: 'recovery_code' };
const passkeyUv: AuthenticationEvent = { method: 'passkey', userVerified: true };
const passkeyNoUv: AuthenticationEvent = { method: 'passkey', userVerified: false };
const emailOtp: AuthenticationEvent = { method: 'email_otp' };
const smsOtp: AuthenticationEvent = { method: 'sms_otp' };

describe('computeAssurance — AAL matrix (§6.2)', () => {
  const cases: Array<[string, AuthenticationEvent[], string, string[]]> = [
    ['password alone', [pwd], ACR_AAL1, ['pwd']],
    ['social login alone', [fed], ACR_AAL1, ['fed']],
    ['passkey without UV', [passkeyNoUv], ACR_AAL1, ['pop']],
    ['password + TOTP', [pwd, totp], ACR_AAL2, ['pwd', 'otp', 'mfa']],
    ['password + passkey (no UV)', [pwd, passkeyNoUv], ACR_AAL2, ['pwd', 'pop', 'mfa']],
    ['password + passkey (UV)', [pwd, passkeyUv], ACR_AAL2, ['pwd', 'pop', 'mfa']],
    ['password + recovery code', [pwd, rc], ACR_AAL2, ['pwd', 'rc', 'mfa']],
    ['social + TOTP', [fed, totp], ACR_AAL2, ['fed', 'otp', 'mfa']],
    ['social + passkey', [fed, passkeyNoUv], ACR_AAL2, ['fed', 'pop', 'mfa']],
    ['passkey alone with UV', [passkeyUv], ACR_AAL2, ['pop', 'mfa']],
    ['TOTP alone (no primary)', [totp], ACR_AAL1, ['otp']],
    ['passkey (no UV) + TOTP — two possession factors', [passkeyNoUv, totp], ACR_AAL1, ['pop', 'otp']],
  ];
  for (const [name, events, acr, amr] of cases) {
    test(name, () => {
      const result = computeAssurance(events);
      expect(result.acr).toBe(acr as never);
      expect(result.amr).toEqual(amr as never);
      expect(result.aal).toBe(acr === ACR_AAL2 ? 2 : 1);
    });
  }

  test('e-mail and SMS OTP never raise acr and never appear in amr', () => {
    for (const events of [[emailOtp], [smsOtp], [pwd, emailOtp], [pwd, smsOtp], [fed, emailOtp, smsOtp]]) {
      const result = computeAssurance(events);
      expect(result.acr).toBe(ACR_AAL1);
      expect(result.amr).not.toContain('mfa');
      expect(result.amr.some((v) => (v as string).includes('email') || (v as string).includes('sms'))).toBe(false);
    }
  });

  test('acrSatisfies: AAL2 satisfies AAL1, not the reverse', () => {
    expect(acrSatisfies(ACR_AAL2, ACR_AAL1)).toBe(true);
    expect(acrSatisfies(ACR_AAL1, ACR_AAL2)).toBe(false);
  });
});

describe('AuthenticationContext', () => {
  test('a sign-in records auth_time, acr/amr and counts as a fresh step-up', () => {
    const at = new Date('2026-01-01T00:00:00Z');
    const ctx = AuthenticationContext.fromSignIn([pwd], at);
    expect(ctx.authTime.toISOString()).toBe(at.toISOString());
    expect(ctx.acr).toBe(ACR_AAL1);
    expect(ctx.lastStepUpAt?.toISOString()).toBe(at.toISOString());
  });

  test('stepping up with TOTP raises the session to AAL2 without moving auth_time', () => {
    const signIn = new Date('2026-01-01T00:00:00Z');
    const stepUp = new Date('2026-01-01T01:00:00Z');
    const ctx = AuthenticationContext.fromSignIn([pwd], signIn).withStepUp([totp], stepUp);
    expect(ctx.acr).toBe(ACR_AAL2);
    expect(ctx.amr).toEqual(['pwd', 'otp', 'mfa']);
    expect(ctx.authTime.toISOString()).toBe(signIn.toISOString());
    expect(ctx.lastStepUpAt?.toISOString()).toBe(stepUp.toISOString());
  });

  test('re-authenticating with the password (max_age) moves auth_time', () => {
    const later = new Date('2026-01-02T00:00:00Z');
    const ctx = AuthenticationContext.fromSignIn([pwd], new Date('2026-01-01T00:00:00Z')).withStepUp([pwd], later);
    expect(ctx.authTime.toISOString()).toBe(later.toISOString());
  });

  test('an e-mail code during step-up changes nothing about assurance', () => {
    const ctx = AuthenticationContext.fromSignIn([pwd]).withStepUp([emailOtp]);
    expect(ctx.acr).toBe(ACR_AAL1);
    expect(ctx.amr).toEqual(['pwd']);
  });

  test('round-trips through its serialised form', () => {
    const ctx = AuthenticationContext.fromSignIn([fed, passkeyUv]);
    expect(AuthenticationContext.fromData(ctx.toData()).toData()).toEqual(ctx.toData());
  });
});
