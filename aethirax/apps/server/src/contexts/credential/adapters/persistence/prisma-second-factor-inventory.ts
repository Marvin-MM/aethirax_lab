import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { ISecondFactorInventory, SecondFactorCounts } from '../../ports/second-factor-inventory.port.js';

export class PrismaSecondFactorInventory implements ISecondFactorInventory {
  constructor(private readonly prisma: PrismaClientType) {}

  async count(userId: string): Promise<SecondFactorCounts> {
    const totp = await this.prisma.userMfaFactor.count({ where: { user_id: userId, type: 'totp', status: 'active' } });
    // Passkeys are added in Phase 5 (webauthn_credentials).
    return { totp, passkeys: 0 };
  }
}
