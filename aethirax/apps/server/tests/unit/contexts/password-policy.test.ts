import { describe, expect, test } from 'bun:test';
import { acceptNewPassword, assertSecondFactorRemovalAllowed, PasswordChangeRequiredError } from '../../../src/contexts/credential/domain/password-policy.js';

describe('password policy (§6.1)', () => {
  test('8–14 characters are accepted only while a second factor is active', () => {
    expect(() => acceptNewPassword('eightchr', false)).toThrow();
    const decision = acceptNewPassword('eightchr', true);
    expect(decision.requiresSecondFactor).toBe(true);
  });

  test('15+ characters never depend on a second factor', () => {
    expect(acceptNewPassword('fifteen chars!!', false).requiresSecondFactor).toBe(false);
    expect(acceptNewPassword('fifteen chars!!', true).requiresSecondFactor).toBe(false);
  });

  test('maximum length is 128 after NFKC normalisation', () => {
    expect(() => acceptNewPassword('a'.repeat(128), false)).not.toThrow();
    expect(() => acceptNewPassword('a'.repeat(129), false)).toThrow();
    // Full-width 'ａ' normalises to 'a': 128 of them is still 128 characters.
    expect(() => acceptNewPassword('ａ'.repeat(128), false)).not.toThrow();
  });

  test('removing the last second factor with a short password requires a password change first', () => {
    expect(() => assertSecondFactorRemovalAllowed({ hasPassword: true, passwordRequiresSecondFactor: true, remainingSecondFactorsAfterRemoval: 0 }))
      .toThrow(PasswordChangeRequiredError);
  });

  test('removal is allowed when another factor remains, or the password is compliant, or there is no password', () => {
    expect(() => assertSecondFactorRemovalAllowed({ hasPassword: true, passwordRequiresSecondFactor: true, remainingSecondFactorsAfterRemoval: 1 })).not.toThrow();
    expect(() => assertSecondFactorRemovalAllowed({ hasPassword: true, passwordRequiresSecondFactor: false, remainingSecondFactorsAfterRemoval: 0 })).not.toThrow();
    expect(() => assertSecondFactorRemovalAllowed({ hasPassword: false, passwordRequiresSecondFactor: false, remainingSecondFactorsAfterRemoval: 0 })).not.toThrow();
  });
});
