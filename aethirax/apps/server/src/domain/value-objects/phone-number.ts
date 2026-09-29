/**
 * PhoneNumber value object.
 * Normalizes to E.164 format: +[country code][subscriber number]
 * Example: +254712345678
 */
import { ValidationError } from '../../shared/errors/index.js';

// E.164: + followed by 1-15 digits
const E164_REGEX = /^\+[1-9]\d{6,14}$/;

export class PhoneNumber {
  private readonly _value: string;

  private constructor(value: string) {
    this._value = value;
  }

  static create(raw: string): PhoneNumber {
    if (!raw || typeof raw !== 'string') {
      throw new ValidationError('Phone number is required');
    }

    const normalized = normalizeToE164(raw.trim());

    if (!E164_REGEX.test(normalized)) {
      throw new ValidationError(
        'Invalid phone number. Please provide a valid international format (e.g., +254712345678)',
      );
    }

    return new PhoneNumber(normalized);
  }

  get value(): string {
    return this._value;
  }

  equals(other: PhoneNumber): boolean {
    return this._value === other._value;
  }

  toString(): string {
    return this._value;
  }
}

/**
 * Attempts to normalize a phone number to E.164 format.
 * Handles common formats:
 *   - +254712345678 (already E.164)
 *   - 0712345678    (local Kenyan format — prefix with +254)
 *   - 254712345678  (missing +)
 */
function normalizeToE164(phone: string): string {
  // Remove all non-numeric characters except leading +
  const stripped = phone.replace(/[^\d+]/g, '');

  if (stripped.startsWith('+')) {
    return stripped;
  }

  // If it starts with 0 and looks like a local East African number
  if (stripped.startsWith('0') && stripped.length >= 9 && stripped.length <= 10) {
    return `+254${stripped.slice(1)}`;
  }

  // If it starts with country code without +
  if (stripped.length >= 10) {
    return `+${stripped}`;
  }

  return stripped;
}
