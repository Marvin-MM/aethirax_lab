/**
 * Authentication assurance (decisions D8, §6.2).
 *
 * Only two levels exist: AAL1 and AAL2. There is no AAL3 (unprovable with
 * attestation `none`).
 *
 * AAL2 is achieved by:
 *   - password + TOTP, password + passkey, password + recovery code
 *   - social login + TOTP, social login + passkey, social login + recovery code
 *   - a passkey on its own when user verification (UV) was performed
 *     (a UV passkey is a multi-factor cryptographic authenticator)
 * Everything else is AAL1: password alone, social login alone, a passkey
 * without UV.
 *
 * E-mail and SMS one-time codes are NEVER authentication factors (NIST
 * SP 800-63B forbids e-mail as an out-of-band authenticator). They may appear
 * in the event list (for example after an e-mail verification step) but are
 * ignored completely: they never add an `amr` value and never raise `acr`.
 *
 * `amr` values follow RFC 8176 where registered: `pwd` (password), `otp`
 * (TOTP), `pop` (passkey proof-of-possession), `mfa` (two or more factors,
 * or a UV passkey). Custom, documented values: `fed` (federated/social
 * login) and `rc` (single-use recovery code, a NIST look-up secret).
 */

export const ACR_AAL1 = 'urn:aethirax:acr:aal1';
export const ACR_AAL2 = 'urn:aethirax:acr:aal2';
export type Acr = typeof ACR_AAL1 | typeof ACR_AAL2;
export const SUPPORTED_ACR_VALUES: readonly Acr[] = [ACR_AAL1, ACR_AAL2];

export type AmrValue = 'pwd' | 'fed' | 'otp' | 'pop' | 'rc' | 'mfa';

export type AuthenticationEvent =
  | { method: 'password' }
  | { method: 'federated'; provider: string }
  | { method: 'totp' }
  | { method: 'passkey'; userVerified: boolean }
  | { method: 'recovery_code' }
  // Verification/recovery mechanisms only — never factors:
  | { method: 'email_otp' }
  | { method: 'sms_otp' };

export type AuthenticationMethod = AuthenticationEvent['method'];

export interface Assurance {
  acr: Acr;
  /** 1 or 2 — the legacy numeric AAL exposed by the deprecated gRPC contract. */
  aal: 1 | 2;
  amr: AmrValue[];
}

const AMR_ORDER: AmrValue[] = ['pwd', 'fed', 'pop', 'otp', 'rc', 'mfa'];

export function computeAssurance(events: readonly AuthenticationEvent[]): Assurance {
  let primary = false; // something-you-know or federated primary login
  let possession = false; // TOTP, passkey (any), recovery code
  let uvPasskey = false;
  const amr = new Set<AmrValue>();

  for (const event of events) {
    switch (event.method) {
      case 'password':
        primary = true;
        amr.add('pwd');
        break;
      case 'federated':
        primary = true;
        amr.add('fed');
        break;
      case 'totp':
        possession = true;
        amr.add('otp');
        break;
      case 'recovery_code':
        possession = true;
        amr.add('rc');
        break;
      case 'passkey':
        possession = true;
        amr.add('pop');
        if (event.userVerified) uvPasskey = true;
        break;
      case 'email_otp':
      case 'sms_otp':
        // Deliberately ignored: never a factor, never an amr value.
        break;
    }
  }

  const aal2 = uvPasskey || (primary && possession);
  if (aal2) amr.add('mfa');
  return {
    acr: aal2 ? ACR_AAL2 : ACR_AAL1,
    aal: aal2 ? 2 : 1,
    amr: AMR_ORDER.filter((value) => amr.has(value)),
  };
}

/** True if `achieved` satisfies `required` (AAL2 satisfies AAL1). */
export function acrSatisfies(achieved: Acr, required: Acr): boolean {
  return required === ACR_AAL1 || achieved === ACR_AAL2;
}

export function isSupportedAcr(value: string): value is Acr {
  return (SUPPORTED_ACR_VALUES as readonly string[]).includes(value);
}

/** Events that count as a primary authentication (they reset auth_time). */
export function isPrimaryAuthentication(event: AuthenticationEvent): boolean {
  return event.method === 'password' || event.method === 'federated' || (event.method === 'passkey' && event.userVerified);
}
