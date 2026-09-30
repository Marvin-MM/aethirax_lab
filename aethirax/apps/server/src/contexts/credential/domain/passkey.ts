/**
 * Passkeys (§9). A passkey is a discoverable WebAuthn credential bound to
 * the Aethirax RP ID (the exact Aethirax host, never a parent domain).
 *
 * Assurance: a user-verified passkey alone is AAL2 (`pop` + `mfa`); without
 * user verification it is AAL1 (`pop`) — see computeAssurance.
 */
export interface Passkey {
  id: string;
  userId: string;
  /** base64url credential ID. */
  credentialId: string;
  publicKey: Uint8Array;
  signCount: number;
  transports: string[];
  aaguid: string | null;
  backupEligible: boolean;
  backupState: boolean;
  deviceName: string;
  createdAt: Date;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
}

/** What account settings may show (no key material, no credential ID). */
export interface PasskeySummary {
  id: string;
  deviceName: string;
  /** Synced (multi-device, backed up) vs device-bound, from the backup flags. */
  synced: boolean;
  createdAt: Date;
  lastUsedAt: Date | null;
}

export function toPasskeySummary(passkey: Passkey): PasskeySummary {
  return {
    id: passkey.id,
    deviceName: passkey.deviceName,
    synced: passkey.backupEligible && passkey.backupState,
    createdAt: passkey.createdAt,
    lastUsedAt: passkey.lastUsedAt,
  };
}

export type SignCountDecision =
  | { kind: 'advance'; next: number }
  | { kind: 'unchanged' }
  /** A counter that was increasing went backwards (possible cloned authenticator). */
  | { kind: 'anomaly' };

/**
 * Sign counter policy (§9.2). Synced passkeys report 0 forever, so a counter
 * that does not increase is never a hard failure; only a counter that was
 * increasing and now goes backwards is recorded as an anomaly.
 */
export function evaluateSignCount(stored: number, presented: number): SignCountDecision {
  if (presented > stored) return { kind: 'advance', next: presented };
  if (stored > 0 && presented < stored) return { kind: 'anomaly' };
  return { kind: 'unchanged' };
}

export const MAX_DEVICE_NAME_LENGTH = 100;

export function normalizeDeviceName(name: string | null | undefined, fallback: string): string {
  const cleaned = (name ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, MAX_DEVICE_NAME_LENGTH);
  return cleaned || fallback;
}
