import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { ISecondFactorInventory, SecondFactorCounts } from '../../ports/second-factor-inventory.port.js';

export class PrismaSecondFactorInventory implements ISecondFactorInventory {
  constructor(private readonly prisma: PrismaClientType) {}

  async count(userId: string): Promise<SecondFactorCounts> {
    const [totp, passkeys] = await Promise.all([
      this.prisma.userMfaFactor.count({ where: { user_id: userId, type: 'totp', status: 'active' } }),
      this.prisma.webAuthnCredential.count({ where: { user_id: userId, revoked_at: null } }),
    ]);
    return { totp, passkeys };
  }
}
