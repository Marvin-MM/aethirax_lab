/**
 * Prisma implementation of IVerificationRepository.
 * Key security feature: ACID OTP verification using SELECT FOR UPDATE
 * inside a serializable transaction to prevent race conditions.
 */
import type {
  IVerificationRepository,
  CreateEmailVerificationInput,
  CreatePhoneVerificationInput,
  PhoneVerificationResult,
} from '../../../ports/outbound/index.js';
import {
  EmailVerification,
  PhoneVerification,
} from '../../../domain/entities/index.js';
import type { PrismaClientType } from './prisma-client.js';
import type {
  EmailVerification as PrismaEmailVerification,
  PhoneVerification as PrismaPhoneVerification,
} from '../../../generated/prisma/client.js';

export class PrismaVerificationRepository implements IVerificationRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  // ---------------------------------------------------------------------------
  // Email Verifications
  // ---------------------------------------------------------------------------

  async createEmailVerification(input: CreateEmailVerificationInput): Promise<EmailVerification> {
    // Supersede any prior active OTP of the same type for this user before
    // inserting the new one (Priority 7) — the attempt counter for this
    // user+type lives separately in Redis and is NOT reset by this.
    const [, record] = await this.prisma.$transaction([
      this.prisma.emailVerification.updateMany({
        where: { user_id: input.userId, type: input.type as never, used_at: null, superseded_at: null },
        data: { superseded_at: new Date() },
      }),
      this.prisma.emailVerification.create({
        data: {
          id: input.id,
          user_id: input.userId,
          type: input.type as never,
          otp_hash: input.otpHash,
          otp_secret_kid: input.otpSecretKid ?? 'v1',
          expires_at: input.expiresAt,
          ip_address: input.ipAddress,
        },
      }),
    ]);
    return this.emailVerificationToDomain(record);
  }

  async findLatestEmailVerification(
    userId: string,
    type: 'email_verification' | 'password_reset' | 'email_change',
  ): Promise<EmailVerification | null> {
    const record = await this.prisma.emailVerification.findFirst({
      where: {
        user_id: userId,
        type: type as never,
        used_at: null,
        expires_at: { gt: new Date() },
      },
      orderBy: { created_at: 'desc' },
    });
    return record ? this.emailVerificationToDomain(record) : null;
  }

  async findEmailVerificationById(id: string): Promise<EmailVerification | null> {
    const record = await this.prisma.emailVerification.findUnique({ where: { id } });
    return record ? this.emailVerificationToDomain(record) : null;
  }

  async markEmailVerificationUsed(id: string): Promise<void> {
    await this.prisma.emailVerification.update({
      where: { id },
      data: { used_at: new Date() },
    });
  }

  /**
   * ACID email OTP verification transaction.
   * Uses SELECT FOR UPDATE to prevent concurrent verification of the same OTP.
   *
   * Steps:
   * 1. Begin transaction
   * 2. SELECT the latest valid OTP row FOR UPDATE (row-level lock)
   * 3. Check expiry, used_at
   * 4. Call verifyFn (argon2 compare)
   * 5. If valid: mark used_at, call onSuccess (updates user record)
   * 6. Commit
   */
  async verifyEmailOtpTransaction(params: {
    userId: string;
    type: 'email_verification' | 'password_reset' | 'email_change';
    verifyFn: (otpHash: string, otpSecretKid: string) => Promise<boolean>;
    onSuccess: (tx: unknown) => Promise<void>;
  }): Promise<{ success: boolean; reason?: string }> {
    let result: { success: boolean; reason?: string } = { success: false, reason: 'not_found' };

    await this.prisma.$transaction(
      async (tx) => {
        // SELECT ... FOR UPDATE to lock the row. Superseded rows are
        // excluded — only the latest, non-superseded OTP is ever valid
        // (Priority 7: requesting a new OTP immediately invalidates the
        // previous one).
        const rows = await tx.$queryRaw<
          Array<{
            id: string;
            otp_hash: string;
            otp_secret_kid: string;
            expires_at: Date;
            used_at: Date | null;
          }>
        >`
          SELECT id, otp_hash, otp_secret_kid, expires_at, used_at
          FROM email_verifications
          WHERE user_id = ${params.userId}::uuid
            AND type = ${params.type}::"VerificationType"
            AND superseded_at IS NULL
          ORDER BY created_at DESC
          LIMIT 1
          FOR UPDATE
        `;

        if (rows.length === 0) {
          result = { success: false, reason: 'not_found' };
          return;
        }

        const row = rows[0]!;

        if (row.used_at !== null) {
          result = { success: false, reason: 'used' };
          return;
        }

        if (new Date() > row.expires_at) {
          result = { success: false, reason: 'expired' };
          return;
        }

        const valid = await params.verifyFn(row.otp_hash, row.otp_secret_kid);
        if (!valid) {
          // Check if it was max attempts (the verifyFn will return false without marking used)
          result = { success: false, reason: 'invalid' };
          return;
        }

        // Mark as used
        await tx.$executeRaw`
          UPDATE email_verifications
          SET used_at = NOW()
          WHERE id = ${row.id}::uuid
        `;

        // Update user (e.g. email_verified = true)
        if (params.type === 'email_verification') {
          await tx.$executeRaw`
            UPDATE users
            SET email_verified = true, updated_at = NOW()
            WHERE id = ${params.userId}::uuid
          `;
        }

        await params.onSuccess(tx);

        result = { success: true };
      },
      {
        // Read Committed: the code row is locked (FOR UPDATE) and re-checked
        // under the lock, which is what makes a code single-use. Serializable
        // would only add false-positive conflicts under concurrent sign-ups.
        timeout: 10000,
      },
    );

    return result;
  }

  // ---------------------------------------------------------------------------
  // Phone Verifications
  // ---------------------------------------------------------------------------

  async createPhoneVerification(input: CreatePhoneVerificationInput): Promise<PhoneVerification> {
    // Supersede any prior active phone OTP for this user before inserting
    // the new one (Priority 7) — see createEmailVerification for rationale.
    const [, record] = await this.prisma.$transaction([
      this.prisma.phoneVerification.updateMany({
        where: { user_id: input.userId, used_at: null, superseded_at: null },
        data: { superseded_at: new Date() },
      }),
      this.prisma.phoneVerification.create({
        data: {
          id: input.id,
          user_id: input.userId,
          phone_number: input.phoneNumber,
          otp_hash: input.otpHash,
          otp_secret_kid: input.otpSecretKid ?? 'v1',
          expires_at: input.expiresAt,
          ip_address: input.ipAddress,
        },
      }),
    ]);
    return this.phoneVerificationToDomain(record);
  }

  async findLatestPhoneVerification(userId: string): Promise<PhoneVerification | null> {
    const record = await this.prisma.phoneVerification.findFirst({
      where: {
        user_id: userId,
        used_at: null,
        expires_at: { gt: new Date() },
      },
      orderBy: { created_at: 'desc' },
    });
    return record ? this.phoneVerificationToDomain(record) : null;
  }

  async markPhoneVerificationUsed(id: string): Promise<void> {
    await this.prisma.phoneVerification.update({
      where: { id },
      data: { used_at: new Date() },
    });
  }

  async verifyPhoneOtpTransaction(params: {
    userId: string;
    verifyFn: (otpHash: string, otpSecretKid: string) => Promise<boolean>;
    onSuccess: (tx: unknown) => Promise<void>;
  }): Promise<PhoneVerificationResult> {
    let result: PhoneVerificationResult = { success: false, reason: 'not_found' };

    await this.prisma.$transaction(
      async (tx) => {
        const rows = await tx.$queryRaw<
          Array<{
            id: string;
            otp_hash: string;
            otp_secret_kid: string;
            expires_at: Date;
            used_at: Date | null;
            phone_number: string;
          }>
        >`
          SELECT id, otp_hash, otp_secret_kid, expires_at, used_at, phone_number
          FROM phone_verifications
          WHERE user_id = ${params.userId}::uuid
            AND superseded_at IS NULL
          ORDER BY created_at DESC
          LIMIT 1
          FOR UPDATE
        `;

        if (rows.length === 0) {
          result = { success: false, reason: 'not_found' };
          return;
        }

        const row = rows[0]!;

        if (row.used_at !== null) {
          result = { success: false, reason: 'used' };
          return;
        }

        if (new Date() > row.expires_at) {
          result = { success: false, reason: 'expired' };
          return;
        }

        const valid = await params.verifyFn(row.otp_hash, row.otp_secret_kid);
        if (!valid) {
          result = { success: false, reason: 'invalid' };
          return;
        }

        await tx.$executeRaw`
          UPDATE phone_verifications
          SET used_at = NOW()
          WHERE id = ${row.id}::uuid
        `;

        // The number being replaced (for the owner's change notice).
        const [owner] = await tx.$queryRaw<{ email: string; phone_number: string | null; phone_verified: boolean }[]>`
          SELECT email, phone_number, phone_verified FROM users WHERE id = ${params.userId}::uuid
        `;

        // Priority 10: the verified number is written to users here, on
        // confirmation only — never eagerly at request time (see
        // SendPhoneVerificationUseCase). If another user won the race and
        // already confirmed this exact number, the unique constraint
        // rejects this UPDATE — surfaced as a friendly conflict, not a
        // crash.
        try {
          await tx.$executeRaw`
            UPDATE users
            SET phone_number = ${row.phone_number}, phone_verified = true, updated_at = NOW()
            WHERE id = ${params.userId}::uuid
          `;
        } catch (err) {
          const pgCode = (err as { code?: string; meta?: { code?: string } })?.meta?.code ?? (err as { code?: string })?.code;
          if (pgCode === '23505' || pgCode === 'P2002') {
            result = { success: false, reason: 'phone_taken' };
            return;
          }
          throw err;
        }

        await params.onSuccess(tx);

        result = {
          success: true,
          email: owner?.email ?? '',
          phoneNumber: row.phone_number,
          previousPhone: owner?.phone_verified && owner.phone_number && owner.phone_number !== row.phone_number ? owner.phone_number : null,
        };
      },
      {
        // Read Committed: the code row is locked (FOR UPDATE) and re-checked
        // under the lock, which is what makes a code single-use. Serializable
        // would only add false-positive conflicts under concurrent sign-ups.
        timeout: 10000,
      },
    );

    return result;
  }

  // ---------------------------------------------------------------------------
  // Cleanup
  // ---------------------------------------------------------------------------

  async deleteExpiredAndUsedBefore(cutoff: Date): Promise<number> {
    const [emailResult, phoneResult] = await Promise.all([
      this.prisma.emailVerification.deleteMany({
        where: {
          AND: [
            { expires_at: { lt: cutoff } },
            { used_at: { not: null } },
          ],
        },
      }),
      this.prisma.phoneVerification.deleteMany({
        where: {
          AND: [
            { expires_at: { lt: cutoff } },
            { used_at: { not: null } },
          ],
        },
      }),
    ]);
    return emailResult.count + phoneResult.count;
  }

  // ---------------------------------------------------------------------------
  // Mappers
  // ---------------------------------------------------------------------------

  private emailVerificationToDomain(record: PrismaEmailVerification): EmailVerification {
    return new EmailVerification({
      id: record.id,
      userId: record.user_id,
      type: record.type as 'email_verification' | 'password_reset' | 'email_change',
      otpHash: record.otp_hash,
      expiresAt: record.expires_at,
      usedAt: record.used_at,
      createdAt: record.created_at,
      ipAddress: record.ip_address,
    });
  }

  private phoneVerificationToDomain(record: PrismaPhoneVerification): PhoneVerification {
    return new PhoneVerification({
      id: record.id,
      userId: record.user_id,
      phoneNumber: record.phone_number,
      otpHash: record.otp_hash,
      expiresAt: record.expires_at,
      usedAt: record.used_at,
      createdAt: record.created_at,
      ipAddress: record.ip_address,
    });
  }
}
