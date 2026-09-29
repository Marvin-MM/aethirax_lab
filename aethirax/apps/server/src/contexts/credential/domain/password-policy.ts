/**
 * Password policy (decision D9, §6.1; NIST SP 800-63B-4).
 *
 *   - 15 characters minimum for password-only accounts;
 *   - 8 characters minimum ONLY while an active second factor (TOTP or a
 *     passkey) exists;
 *   - 128 characters maximum after NFKC normalisation;
 *   - no composition rules; breach/blocklist checks are separate.
 *
 * Length rules themselves live in the Password value object; this module
 * adds the lifecycle rule: a password that is only acceptable because of a
 * second factor must be replaced before the last second factor is removed.
 */
import { Password } from '../../../domain/value-objects/password.js';
import { AuthError } from '../../../shared/errors/index.js';

export const PASSWORD_ONLY_MIN_LENGTH = 15;
export const WITH_SECOND_FACTOR_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 128;

export interface NewPasswordDecision {
  password: Password;
  /** Persist as users.password_requires_second_factor. */
  requiresSecondFactor: boolean;
}

/** Validates a new password for an account with (or without) an active second factor. */
export function acceptNewPassword(raw: string, hasActiveSecondFactor: boolean): NewPasswordDecision {
  const password = Password.create(raw, hasActiveSecondFactor);
  return {
    password,
    requiresSecondFactor: [...password.rawValue].length < PASSWORD_ONLY_MIN_LENGTH,
  };
}

export class PasswordChangeRequiredError extends AuthError {
  constructor() {
    super(
      'Set a password of at least 15 characters before removing your last second factor.',
      'PASSWORD_CHANGE_REQUIRED',
      409,
    );
  }
}

/**
 * Guards removal of a second factor. Throws when the removal would leave an
 * account with a short (second-factor-dependent) password and no factor.
 */
export function assertSecondFactorRemovalAllowed(params: {
  hasPassword: boolean;
  passwordRequiresSecondFactor: boolean;
  remainingSecondFactorsAfterRemoval: number;
}): void {
  if (params.remainingSecondFactorsAfterRemoval > 0) return;
  if (params.hasPassword && params.passwordRequiresSecondFactor) {
    throw new PasswordChangeRequiredError();
  }
}
