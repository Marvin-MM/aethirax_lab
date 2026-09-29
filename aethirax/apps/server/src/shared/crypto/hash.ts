import { createHash, timingSafeEqual } from 'node:crypto';

/** Hex SHA-256 of the UTF-8 encoding of the given parts, joined by a newline. */
export function sha256Hex(...parts: string[]): string {
  return createHash('sha256').update(parts.join('\n'), 'utf8').digest('hex');
}

/** Constant-time comparison of two strings (false when lengths differ). */
export function constantTimeEquals(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  return left.length === right.length && timingSafeEqual(left, right);
}
