/**
 * Recovery code generation (Priority 11).
 * Each code is 128 bits of randomness, Base32-encoded and grouped into
 * 4-character chunks for readability (e.g. "A4DQ-OBYH-A4DQ-OBYH-A4DQ").
 * These are NOT 6-digit codes — the entropy requirement here is much
 * higher since recovery codes bypass the second factor entirely.
 */
import { randomBytes } from 'node:crypto';
import { ScureBase32Plugin } from 'otplib';

const RECOVERY_CODE_COUNT = 10;
const RECOVERY_CODE_ENTROPY_BYTES = 16; // 128 bits
const GROUP_SIZE = 4;

const base32 = new ScureBase32Plugin();

function formatGrouped(raw: string): string {
  const groups: string[] = [];
  for (let i = 0; i < raw.length; i += GROUP_SIZE) {
    groups.push(raw.slice(i, i + GROUP_SIZE));
  }
  return groups.join('-');
}

export function generateRecoveryCodes(count: number = RECOVERY_CODE_COUNT): string[] {
  return Array.from({ length: count }, () => {
    const bytes = randomBytes(RECOVERY_CODE_ENTROPY_BYTES);
    return formatGrouped(base32.encode(bytes));
  });
}

/** Normalizes user input (strips dashes/whitespace, uppercases) before hashing/comparison. */
export function normalizeRecoveryCode(input: string): string {
  return input.replace(/[\s-]/g, '').toUpperCase();
}
