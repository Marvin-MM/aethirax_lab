/** Active second factors of a user (TOTP authenticators and passkeys). */
export interface SecondFactorCounts {
  totp: number;
  passkeys: number;
}

export interface ISecondFactorInventory {
  count(userId: string): Promise<SecondFactorCounts>;
}

export function totalSecondFactors(counts: SecondFactorCounts): number {
  return counts.totp + counts.passkeys;
}
