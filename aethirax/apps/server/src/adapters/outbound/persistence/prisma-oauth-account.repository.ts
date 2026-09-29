/**
 * Prisma implementation of IOAuthAccountRepository.
 * Priority 12: this table is a pure link record — no provider tokens are
 * ever persisted here.
 */
import type {
  IOAuthAccountRepository,
  CreateOAuthAccountInput,
} from '../../../ports/outbound/index.js';
import { OAuthAccount } from '../../../domain/entities/index.js';
import type { PrismaClientType } from './prisma-client.js';
import type { OAuthAccount as PrismaOAuthAccount } from '../../../generated/prisma/client.js';
import type { OAuthProvider } from '../../../shared/types/index.js';

export class PrismaOAuthAccountRepository implements IOAuthAccountRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async findByProvider(
    provider: OAuthProvider,
    providerUserId: string,
  ): Promise<OAuthAccount | null> {
    const record = await this.prisma.oAuthAccount.findUnique({
      where: {
        provider_provider_user_id: {
          provider: provider as never,
          provider_user_id: providerUserId,
        },
      },
    });
    return record ? this.toDomain(record) : null;
  }

  async findByUserId(userId: string): Promise<OAuthAccount[]> {
    const records = await this.prisma.oAuthAccount.findMany({
      where: { user_id: userId },
    });
    return records.map((r) => this.toDomain(r));
  }

  async create(input: CreateOAuthAccountInput): Promise<OAuthAccount> {
    const record = await this.prisma.oAuthAccount.create({
      data: {
        id: input.id,
        user_id: input.userId,
        provider: input.provider as never,
        provider_user_id: input.providerUserId,
      },
    });
    return this.toDomain(record);
  }

  async createUserAndAccount(user: import('../../../ports/outbound/index.js').CreateUserInput, account: CreateOAuthAccountInput): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.user.create({ data: {
        id: user.id, email: user.email.toLowerCase(), password_hash: user.passwordHash,
        first_name: user.firstName, last_name: user.lastName, username: user.username ?? null,
        phone_number: user.phoneNumber ?? null, avatar_url: user.avatarUrl ?? null,
        email_verified: user.emailVerified ?? false, role_id: user.roleId ?? null,
      } });
      await tx.oAuthAccount.create({ data: {
        id: account.id, user_id: account.userId, provider: account.provider as never,
        provider_user_id: account.providerUserId,
      } });
    });
  }

  async deleteByUserIdAndProvider(userId: string, provider: OAuthProvider): Promise<void> {
    await this.prisma.oAuthAccount.deleteMany({
      where: { user_id: userId, provider: provider as never },
    });
  }

  private toDomain(record: PrismaOAuthAccount): OAuthAccount {
    return new OAuthAccount({
      id: record.id,
      userId: record.user_id,
      provider: record.provider as OAuthProvider,
      providerUserId: record.provider_user_id,
      createdAt: record.created_at,
      updatedAt: record.updated_at,
    });
  }
}
