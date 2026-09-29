/**
 * Email value object.
 * Guarantees: lowercase normalized, format-validated.
 * Immutable — no mutation after construction.
 */
import { ValidationError } from '../../shared/errors/index.js';

const EMAIL_REGEX = /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/;
const MAX_EMAIL_LENGTH = 254; // RFC 5321

export class Email {
  private readonly _value: string;

  private constructor(value: string) {
    this._value = value;
  }

  static create(raw: string): Email {
    if (!raw || typeof raw !== 'string') {
      throw new ValidationError('Email is required');
    }

    const normalized = raw.trim().toLowerCase();

    if (normalized.length > MAX_EMAIL_LENGTH) {
      throw new ValidationError(`Email must not exceed ${MAX_EMAIL_LENGTH} characters`);
    }

    if (!EMAIL_REGEX.test(normalized)) {
      throw new ValidationError('Invalid email address format');
    }

    return new Email(normalized);
  }

  get value(): string {
    return this._value;
  }

  equals(other: Email): boolean {
    return this._value === other._value;
  }

  toString(): string {
    return this._value;
  }
}
