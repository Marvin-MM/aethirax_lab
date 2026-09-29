/**
 * Username value object.
 * Rules: alphanumeric + underscore, 3–30 characters.
 * Case-insensitive for uniqueness checks (stored as provided, checked lowercase).
 */
import { ValidationError } from '../../shared/errors/index.js';

const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,30}$/;

export class Username {
  private readonly _value: string;

  private constructor(value: string) {
    this._value = value;
  }

  static create(raw: string): Username {
    if (!raw || typeof raw !== 'string') {
      throw new ValidationError('Username is required');
    }

    const trimmed = raw.trim();

    if (!USERNAME_REGEX.test(trimmed)) {
      throw new ValidationError(
        'Username must be 3–30 characters and contain only letters, numbers, and underscores',
      );
    }

    return new Username(trimmed);
  }

  get value(): string {
    return this._value;
  }

  get normalized(): string {
    return this._value.toLowerCase();
  }

  equals(other: Username): boolean {
    return this.normalized === other.normalized;
  }

  toString(): string {
    return this._value;
  }
}
