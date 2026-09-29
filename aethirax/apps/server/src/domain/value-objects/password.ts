/**
 * Password value object.
 * Policy follows NIST SP 800-63B-4 (Priority 6), not the old composition-rule
 * approach:
 *   - Minimum 15 characters for password-only accounts, 8 when the account
 *     has MFA enabled (a second factor reduces the password's load-bearing
 *     share of account security).
 *   - Maximum 128 characters (no truncation — the policy floor is 64, this
 *     stays well above it; Argon2id itself does not truncate long inputs).
 *   - All printable Unicode allowed, including spaces. Only Unicode control
 *     characters (category Cc) are rejected.
 *   - NFKC-normalized before hashing, so visually-identical strings with
 *     different Unicode representations hash identically.
 *   - NO composition rules: no required uppercase/lowercase/digit/special
 *     character. Composition rules push users toward predictable
 *     substitutions (Password1! style) without adding real entropy.
 *   - Breach-checking (HaveIBeenPwned k-anonymity) is a separate, async
 *     concern handled by IBreachChecker at the use-case level — deferred
 *     per the README scope-outs, not implemented in this value object.
 *
 * This is the ONLY place password length/character policy is defined.
 */
import { ValidationError } from '../../shared/errors/index.js';

const MIN_LENGTH_PASSWORD_ONLY = 15;
const MIN_LENGTH_WITH_MFA = 8;
const MAX_LENGTH = 128;

interface PasswordStrengthResult {
  valid: boolean;
  reasons: string[];
}

export function checkPasswordStrength(password: string, mfaEnabled = false): PasswordStrengthResult {
  const reasons: string[] = [];
  const minLength = mfaEnabled ? MIN_LENGTH_WITH_MFA : MIN_LENGTH_PASSWORD_ONLY;

  if (password.length < minLength) {
    reasons.push(`Password must be at least ${minLength} characters long`);
  }
  if (password.length > MAX_LENGTH) {
    reasons.push(`Password must not exceed ${MAX_LENGTH} characters`);
  }
  if (/\p{Cc}/u.test(password)) {
    reasons.push('Password must not contain control characters');
  }

  return { valid: reasons.length === 0, reasons };
}

export class Password {
  private readonly _rawValue: string;

  private constructor(value: string) {
    this._rawValue = value;
  }

  /**
   * Creates a Password value object, validating strength.
   * Call this for new passwords (signup, reset, change).
   * @param mfaEnabled - pass true when the account already has MFA enabled,
   *   lowering the minimum length from 15 to 8 (NIST SP 800-63B-4).
   */
  static create(raw: string, mfaEnabled = false): Password {
    if (!raw || typeof raw !== 'string') {
      throw new ValidationError('Password is required');
    }

    // NFKC-normalize before any length/strength check or hashing so the
    // policy and the stored hash are based on the same canonical form.
    const normalized = raw.normalize('NFKC');

    const { valid, reasons } = checkPasswordStrength(normalized, mfaEnabled);
    if (!valid) {
      throw new ValidationError(reasons[0] ?? 'Invalid password', reasons);
    }

    return new Password(normalized);
  }

  /**
   * Creates a Password for comparison only (no strength check).
   * Use for login where we're comparing against the stored hash.
   */
  static fromRaw(raw: string): Password {
    if (!raw || typeof raw !== 'string') {
      throw new ValidationError('Password is required');
    }
    return new Password(raw.normalize('NFKC'));
  }

  /**
   * Returns the raw (unhashed) password value.
   * This MUST only be used immediately before hashing.
   * Never log or persist this value.
   */
  get rawValue(): string {
    return this._rawValue;
  }
}
