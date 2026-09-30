/**
 * 12-digit one-time codes (§10.1–§10.3): "this wasn't me" report codes,
 * Path B cancellation codes and e-mail change revert codes.
 *
 * Shown grouped for readability ("1234 5678 9012"); any spacing or dashes
 * the user types are ignored. Stored only as a keyed HMAC with its key id.
 */
import { randomInt } from 'node:crypto';

export const SECURITY_CODE_DIGITS = 12;
export const SECURITY_CODE_TTL_SECONDS = 7 * 24 * 60 * 60;

export function generateSecurityCode(): string {
  let code = '';
  for (let i = 0; i < SECURITY_CODE_DIGITS; i++) code += String(randomInt(0, 10));
  return code;
}

/** "1234 5678 9012" */
export function formatSecurityCode(code: string): string {
  return code.replace(/(\d{4})(?=\d)/g, '$1 ');
}

/** Digits only; null when it cannot be a security code. */
export function normalizeSecurityCode(input: string): string | null {
  const digits = input.replace(/[\s-]/g, '');
  return /^\d{12}$/.test(digits) ? digits : null;
}
