/**
 * Blocks sensitive account changes while they are not allowed — for example
 * during the waiting period of a Path B account recovery (§10.1), when
 * e-mail, recovery-email and second-factor changes are frozen.
 */
export type SensitiveChange = 'email' | 'recovery_email' | 'second_factor';

export interface ISensitiveChangeGuard {
  assertAllowed(userId: string, change: SensitiveChange): Promise<void>;
}

/** Allows everything. Replaced by the recovery-aware guard in Phase 6. */
export const allowAllSensitiveChanges: ISensitiveChangeGuard = {
  async assertAllowed() {},
};
