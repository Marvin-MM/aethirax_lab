/**
 * Prisma implementation of IMfaFactorRepository (Priority 11).
 */
import type { IMfaFactorRepository, MfaFactorRecord } from '../../../ports/outbound/index.js';
import type { PrismaClientType } from './prisma-client.js';
import type { UserMfaFactor as PrismaMfaFactor } from '../../../generated/prisma/client.js';

export class PrismaMfaFactorRepository implements IMfaFactorRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: {
    id: string;
    userId: string;
    type: 'totp' | 'webauthn';
    secretEncrypted: string;
    expiresAt: Date;
  }): Promise<MfaFactorRecord> {
    const record = await this.prisma.userMfaFactor.create({
      data: {
        id: input.id,
        user_id: input.userId,
        type: input.type as never,
        status: 'pending',
        secret_encrypted: input.secretEncrypted,
        expires_at: input.expiresAt,
      },
    });
    return this.toDomain(record);
  }

  async findActiveTotpByUserId(userId: string): Promise<MfaFactorRecord | null> {
    const record = await this.prisma.userMfaFactor.findFirst({
      where: { user_id: userId, type: 'totp', status: 'active' },
      orderBy: { activated_at: 'desc' },
    });
    return record ? this.toDomain(record) : null;
  }

  async findPendingTotpByUserId(userId: string): Promise<MfaFactorRecord | null> {
    const record = await this.prisma.userMfaFactor.findFirst({
      where: { user_id: userId, type: 'totp', status: 'pending', expires_at: { gt: new Date() } },
      orderBy: { created_at: 'desc' },
    });
    return record ? this.toDomain(record) : null;
  }

  async expireAllPendingForUser(userId: string): Promise<void> {
    await this.prisma.userMfaFactor.updateMany({
      where: { user_id: userId, status: 'pending' },
      data: { status: 'revoked' },
    });
  }

  async activate(id: string): Promise<void> {
    await this.prisma.userMfaFactor.update({
      where: { id },
      data: { status: 'active', activated_at: new Date() },
    });
  }

  async revokeAllForUser(userId: string): Promise<void> {
    await this.prisma.userMfaFactor.updateMany({
      where: { user_id: userId },
      data: { status: 'revoked' },
    });
  }

  async touchLastUsedAt(id: string): Promise<void> {
    await this.prisma.userMfaFactor.update({
      where: { id },
      data: { last_used_at: new Date() },
    });
  }

  private toDomain(record: PrismaMfaFactor): MfaFactorRecord {
    return {
      id: record.id,
      userId: record.user_id,
      type: record.type as 'totp' | 'webauthn',
      status: record.status as 'pending' | 'active' | 'revoked',
      secretEncrypted: record.secret_encrypted,
      label: record.label,
      createdAt: record.created_at,
      activatedAt: record.activated_at,
      expiresAt: record.expires_at,
      lastUsedAt: record.last_used_at,
    };
  }
}
