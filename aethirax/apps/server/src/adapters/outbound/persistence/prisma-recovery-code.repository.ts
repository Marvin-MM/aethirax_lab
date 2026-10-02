/**
 * Prisma implementation of IRecoveryCodeRepository (Priority 11).
 * Codes are stored HMAC-hashed (never plaintext) and consumed atomically
 * inside a transaction with row locking, mirroring the OTP verification
 * pattern (SELECT ... FOR UPDATE) to prevent a single code being used twice
 * by concurrent requests.
 */
import type { IRecoveryCodeRepository } from '../../../ports/outbound/index.js';
import type { PrismaClientType } from './prisma-client.js';

export class PrismaRecoveryCodeRepository implements IRecoveryCodeRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async createMany(userId: string, codes: { id: string; codeHash: string; codeKid: string }[]): Promise<void> {
    await this.prisma.userRecoveryCode.createMany({
      data: codes.map((c) => ({
        id: c.id,
        user_id: userId,
        code_hash: c.codeHash,
        code_kid: c.codeKid,
      })),
    });
  }

  async consume(userId: string, verify: (codeHash: string, codeKid: string) => Promise<boolean>): Promise<boolean> {
    let consumed = false;

    await this.prisma.$transaction(
      async (tx) => {
        const rows = await tx.$queryRaw<Array<{ id: string; code_hash: string; code_kid: string }>>`
          SELECT id, code_hash, code_kid
          FROM user_recovery_codes
          WHERE user_id = ${userId}::uuid
            AND used_at IS NULL
          FOR UPDATE
        `;

        for (const row of rows) {
          if (await verify(row.code_hash, row.code_kid)) {
            await tx.$executeRaw`
              UPDATE user_recovery_codes SET used_at = NOW() WHERE id = ${row.id}::uuid
            `;
            consumed = true;
            return;
          }
        }
      },
      // Read Committed: the candidate rows are locked (FOR UPDATE) and `used_at`
      // is re-checked under the lock, so a code is consumed once.
      { timeout: 10000 },
    );

    return consumed;
  }

  async deleteAllForUser(userId: string): Promise<void> {
    await this.prisma.userRecoveryCode.deleteMany({ where: { user_id: userId } });
  }

  async countRemaining(userId: string): Promise<number> {
    return this.prisma.userRecoveryCode.count({ where: { user_id: userId, used_at: null } });
  }
}
