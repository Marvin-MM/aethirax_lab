/**
 * PKCE (RFC 7636). S256 only — `plain` is rejected (§8.4).
 */
import { createHash } from 'node:crypto';

const VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;

export function isValidCodeChallenge(challenge: string): boolean {
  return CHALLENGE.test(challenge);
}

export function verifyPkce(verifier: string | undefined | null, challenge: string | null): boolean {
  // No challenge at authorization (conformance-test clients only): a verifier
  // must not appear either (RFC 7636 §4.6 cannot be checked without one).
  if (challenge === null) return !verifier;
  if (!verifier || !VERIFIER.test(verifier)) return false;
  const computed = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return computed.length === challenge.length && computed === challenge;
}
