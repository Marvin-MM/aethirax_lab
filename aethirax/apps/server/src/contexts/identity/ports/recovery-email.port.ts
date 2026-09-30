export interface RecoveryEmailRecord {
  userId: string;
  /** Active (verified) recovery address, if any. */
  email: string | null;
  verifiedAt: Date | null;
  /** Address awaiting verification; the active value is untouched until then. */
  pendingEmail: string | null;
  pendingRequestedAt: Date | null;
}

export interface IRecoveryEmailRepository {
  findByUserId(userId: string): Promise<RecoveryEmailRecord | null>;
  setPending(userId: string, email: string, at: Date): Promise<void>;
  /** Promotes the pending address to active; returns the new active address, or null when nothing was pending. */
  promotePending(userId: string, at: Date, tx?: unknown): Promise<string | null>;
  remove(userId: string): Promise<void>;
  /** Users whose ACTIVE recovery address is `email` (report codes sent there). */
  findUserIdsByActiveEmail(email: string): Promise<string[]>;
}
