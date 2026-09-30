import type { Passkey } from '../domain/passkey.js';

export interface NewPasskey {
  userId: string;
  credentialId: string;
  publicKey: Uint8Array;
  signCount: number;
  transports: string[];
  aaguid: string | null;
  backupEligible: boolean;
  backupState: boolean;
  deviceName: string;
}

export interface IPasskeyRepository {
  create(input: NewPasskey): Promise<Passkey>;
  /** Active (non-revoked) credential by its WebAuthn credential ID. */
  findActiveByCredentialId(credentialId: string): Promise<Passkey | null>;
  listActive(userId: string): Promise<Passkey[]>;
  findActiveById(userId: string, id: string): Promise<Passkey | null>;
  recordUse(id: string, signCount: number | null, backupState: boolean, at: Date): Promise<void>;
  rename(userId: string, id: string, deviceName: string): Promise<boolean>;
  revoke(userId: string, id: string, at: Date): Promise<boolean>;
  /** Path B completion / security review: revokes every passkey of the user. */
  revokeAll(userId: string, at: Date): Promise<number>;
}

export type WebAuthnCeremony = 'register' | 'login' | 'mfa' | 'step_up';

export interface StoredChallenge {
  challenge: string;
  /** Known user the ceremony is bound to (null for the usernameless login). */
  userId: string | null;
}

/** Single-use challenges (5 min), keyed by ceremony + binding (interaction id or session handle). */
export interface IWebAuthnChallengeStore {
  put(ceremony: WebAuthnCeremony, binding: string, value: StoredChallenge, ttlSeconds: number): Promise<void>;
  /** Atomic get-and-delete. */
  take(ceremony: WebAuthnCeremony, binding: string): Promise<StoredChallenge | null>;
}
