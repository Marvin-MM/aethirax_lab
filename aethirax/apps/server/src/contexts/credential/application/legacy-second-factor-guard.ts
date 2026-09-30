/**
 * The legacy direct-auth API (D12) only knows TOTP and recovery codes as a
 * second step. An account whose only second factor is a passkey must not be
 * reduced to password-only there: it is sent to the hosted sign-in instead.
 */
import type { ISecondFactorInventory } from '../ports/second-factor-inventory.port.js';
import { AuthError } from '../../../shared/errors/index.js';

export async function assertLegacySecondStepPossible(
  inventory: ISecondFactorInventory | undefined,
  user: { id: string; mfaEnabled: boolean },
): Promise<void> {
  if (!inventory || user.mfaEnabled) return;
  if ((await inventory.count(user.id)).passkeys > 0) {
    throw new AuthError('This account signs in with a passkey. Use the Aethirax sign-in page.', 'PASSKEY_SIGN_IN_REQUIRED', 403);
  }
}
