/**
 * Unit tests for domain value objects.
 * Tests match the actual VO implementations — including normalization behaviour.
 */
import { describe, it, expect } from 'bun:test';
import { Email } from '../../../src/domain/value-objects/email.js';
import { Password } from '../../../src/domain/value-objects/password.js';
import { PhoneNumber } from '../../../src/domain/value-objects/phone-number.js';

// ---------------------------------------------------------------------------
// Email value object
// ---------------------------------------------------------------------------
describe('Email', () => {
  it('accepts a valid email', () => {
    const email = Email.create('user@example.com');
    expect(email.value).toBe('user@example.com');
  });

  it('lowercases the email', () => {
    const email = Email.create('USER@EXAMPLE.COM');
    expect(email.value).toBe('user@example.com');
  });

  it('throws on a missing @', () => {
    expect(() => Email.create('notanemail')).toThrow();
  });

  it('throws on empty string', () => {
    expect(() => Email.create('')).toThrow();
  });

  it('normalizes by trimming whitespace', () => {
    const email = Email.create('  user@example.com  ');
    expect(email.value).toBe('user@example.com');
  });
});

// ---------------------------------------------------------------------------
// Password value object (Priority 6: NIST SP 800-63B-4 policy)
// ---------------------------------------------------------------------------
describe('Password', () => {
  it('accepts a 15-character password with no composition requirements', () => {
    const pwd = Password.create('all lowercase letters and spaces');
    expect(pwd.rawValue.length).toBeGreaterThanOrEqual(15);
  });

  it('rejects a 14-character password (password-only account)', () => {
    expect(() => Password.create('a'.repeat(14))).toThrow();
  });

  it('accepts exactly 15 characters (password-only account)', () => {
    const pwd = Password.create('a'.repeat(15));
    expect(pwd.rawValue).toHaveLength(15);
  });

  it('accepts an 8-character password when mfaEnabled is true', () => {
    const pwd = Password.create('a'.repeat(8), true);
    expect(pwd.rawValue).toHaveLength(8);
  });

  it('rejects a 7-character password even with mfaEnabled true', () => {
    expect(() => Password.create('a'.repeat(7), true)).toThrow();
  });

  it('accepts 64+ characters without truncation', () => {
    const long = 'a'.repeat(64);
    const pwd = Password.create(long);
    expect(pwd.rawValue).toHaveLength(64);
  });

  it('rejects passwords over the 128-character maximum', () => {
    expect(() => Password.create('a'.repeat(129))).toThrow();
  });

  it('does not require uppercase, digits, or special characters', () => {
    const pwd = Password.create('justplainlowercaseletters');
    expect(pwd.rawValue).toBe('justplainlowercaseletters');
  });

  it('allows spaces and printable Unicode', () => {
    const pwd = Password.create('correct horse battery staple 日本語');
    expect(pwd.rawValue).toContain(' ');
  });

  it('rejects control characters', () => {
    expect(() => Password.create(`validlengthpassword${String.fromCharCode(0)}`)).toThrow();
  });

  it('throws on empty string', () => {
    expect(() => Password.create('')).toThrow();
  });

  it('NFKC-normalizes before storage', () => {
    // U+FB01 (ﬁ ligature) NFKC-normalizes to "fi"
    const pwd = Password.create('ﬁfteen character pwd');
    expect(pwd.rawValue.startsWith('fifteen')).toBe(true);
  });

  it('fromRaw skips strength check (for login comparisons)', () => {
    // "weak" password is allowed via fromRaw
    const pwd = Password.fromRaw('weak');
    expect(pwd.rawValue).toBe('weak');
  });
});

// ---------------------------------------------------------------------------
// PhoneNumber value object
//
// The VO normalises numbers to E.164 rather than rejecting non-canonical forms.
//   '254700000000'  → '+254700000000'  (prepends +, valid)
//   '+254abc000000' → '+254000000'     (strips letters, too short → throws)
// ---------------------------------------------------------------------------
describe('PhoneNumber', () => {
  it('accepts a valid E.164 number', () => {
    const phone = PhoneNumber.create('+254700000000');
    expect(phone.value).toBe('+254700000000');
  });

  it('normalizes a number without + prefix by prepending +', () => {
    // '254700000000' (12 digits) → '+254700000000' — intentional normalization
    const phone = PhoneNumber.create('254700000000');
    expect(phone.value).toBe('+254700000000');
  });

  it('normalizes a local Kenyan 0-prefix number to E.164', () => {
    // '0712345678' (10 chars starting with 0) → '+254712345678'
    const phone = PhoneNumber.create('0712345678');
    expect(phone.value).toBe('+254712345678');
  });

  it('strips letters and throws if result is too short to be valid E.164', () => {
    // '+254abc' → strips letters → '+254' → fails E164 regex → throws
    expect(() => PhoneNumber.create('+abc')).toThrow();
  });

  it('throws on too short number', () => {
    expect(() => PhoneNumber.create('+123')).toThrow();
  });

  it('throws on empty string', () => {
    expect(() => PhoneNumber.create('')).toThrow();
  });
});
