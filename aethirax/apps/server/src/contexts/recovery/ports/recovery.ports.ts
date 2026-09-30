import type { RecoveryChannel, RecoveryRequest, RecoveryStatus } from '../domain/recovery-request.js';

export type SecurityCodePurpose = 'report' | 'recovery_cancel';

export interface StoredSecurityCode {
  id: string;
  userId: string;
  purpose: SecurityCodePurpose;
  refId: string | null;
  codeHash: string;
  kid: string;
}

export interface ISecurityCodeRepository {
  create(input: { userId: string; purpose: SecurityCodePurpose; refId: string | null; codeHash: string; kid: string; expiresAt: Date }): Promise<void>;
  /** Unused, unexpired codes of a user for a purpose (newest first, bounded). */
  findUsable(userId: string, purpose: SecurityCodePurpose, now: Date): Promise<StoredSecurityCode[]>;
  /** Atomically marks a code used; false when it was already used. */
  markUsed(id: string, at: Date): Promise<boolean>;
  invalidateAll(userId: string, purpose: SecurityCodePurpose, refId: string | null, at: Date): Promise<void>;
  purgeExpired(before: Date): Promise<number>;
}

export interface ISecurityReportRepository {
  create(input: { userId: string; notificationType: string | null; ipAddress: string; userAgent: string }): Promise<string>;
}

export interface IRecoveryRequestRepository {
  create(input: { userId: string; channel: RecoveryChannel; availableAt: Date; ipAddress: string; userAgent: string }): Promise<RecoveryRequest>;
  findActiveForUser(userId: string): Promise<RecoveryRequest | null>;
  findById(id: string): Promise<RecoveryRequest | null>;
  /** Requests the scheduler must look at (pending or ready). */
  listActive(limit: number): Promise<RecoveryRequest[]>;
  /** Conditional status transition; false when the request was not in one of `from`. */
  transition(id: string, from: RecoveryStatus[], to: RecoveryStatus, fields?: { cancelReason?: string; at?: Date }): Promise<boolean>;
  markNotified(id: string, which: 'halfway' | 'final', at: Date): Promise<boolean>;
}

export interface EmailChangeRecord {
  id: string;
  userId: string;
  oldEmail: string;
  newEmail: string;
  revertCodeHash: string;
  revertCodeKid: string;
  revertExpiresAt: Date;
  revertedAt: Date | null;
}

export interface IEmailChangeHistoryRepository {
  create(input: Omit<EmailChangeRecord, 'id' | 'revertedAt'>): Promise<EmailChangeRecord>;
  /** Open (unreverted, unexpired) records whose OLD address matches. */
  findOpenByOldEmail(oldEmail: string, now: Date): Promise<EmailChangeRecord[]>;
  markReverted(id: string, at: Date): Promise<boolean>;
  purgeClosed(before: Date): Promise<number>;
}

/** Hard-delete support (§10.4). */
export interface IUserLifecycleRepository {
  findDueForHardDelete(now: Date, limit: number): Promise<string[]>;
  /**
   * Deletes the user row and every credential, identity, session, grant,
   * recovery and pending-change row (FK cascades), in one transaction.
   * `audit_logs`, `terms_acceptances` and `security_reports` keep their
   * FK-free user IDs. Returns false when the user was not (or no longer)
   * scheduled for deletion — the job is idempotent.
   */
  hardDelete(userId: string, now: Date): Promise<boolean>;
}
