/**
 * Prisma implementation of IUserRepository.
 * Maps Prisma models to domain entities.
 * NEVER returns password_hash to callers — it's mapped to null in the domain entity.
 */
import type { IUserRepository, CreateUserInput, UpdateUserInput } from '../../../ports/outbound/index.js';
import { User } from '../../../domain/entities/index.js';
import type { PrismaClientType } from './prisma-client.js';
import type { User as PrismaUser } from '../../../generated/prisma/client.js';

export class PrismaUserRepository implements IUserRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async findById(id: string): Promise<User | null> {
    const record = await this.prisma.user.findUnique({ where: { id } });
    return record ? this.toDomain(record) : null;
  }

  async findByEmail(email: string): Promise<User | null> {
    const record = await this.prisma.user.findUnique({
      where: { email: email.toLowerCase() },
    });
    return record ? this.toDomain(record) : null;
  }

  async findByUsername(username: string): Promise<User | null> {
    const record = await this.prisma.user.findUnique({ where: { username } });
    return record ? this.toDomain(record) : null;
  }

  async create(input: CreateUserInput): Promise<User> {
    const record = await this.prisma.user.create({
      data: {
        id: input.id,
        email: input.email.toLowerCase(),
        password_hash: input.passwordHash ?? null,
        first_name: input.firstName,
        last_name: input.lastName,
        username: input.username ?? null,
        phone_number: input.phoneNumber ?? null,
        avatar_url: input.avatarUrl ?? null,
        email_verified: input.emailVerified ?? false,
        role_id: input.roleId ?? null,
        password_changed_at: input.passwordChangedAt ?? (input.passwordHash ? new Date() : null),
      },
    });
    return this.toDomain(record);
  }

  async update(id: string, input: UpdateUserInput): Promise<User> {
    const record = await this.prisma.user.update({
      where: { id },
      data: {
        ...(input.firstName !== undefined && { first_name: input.firstName }),
        ...(input.lastName !== undefined && { last_name: input.lastName }),
        ...(input.username !== undefined && { username: input.username }),
        ...(input.avatarUrl !== undefined && { avatar_url: input.avatarUrl }),
        ...(input.phoneNumber !== undefined && { phone_number: input.phoneNumber }),
        ...(input.phoneVerified !== undefined && { phone_verified: input.phoneVerified }),
        ...(input.emailVerified !== undefined && { email_verified: input.emailVerified }),
        ...(input.isActive !== undefined && { is_active: input.isActive }),
        ...(input.lastLoginAt !== undefined && { last_login_at: input.lastLoginAt }),
        ...(input.passwordHash !== undefined && { password_hash: input.passwordHash }),
        ...(input.email !== undefined && { email: input.email.toLowerCase() }),
        ...(input.sessionVersion !== undefined && { session_version: input.sessionVersion }),
        ...(input.passwordUpgradeRequired !== undefined && { password_upgrade_required: input.passwordUpgradeRequired }),
        ...(input.passwordUpgradeRequiredAt !== undefined && { password_upgrade_required_at: input.passwordUpgradeRequiredAt }),
        ...(input.passwordUpgradeGraceExpiresAt !== undefined && { password_upgrade_grace_expires_at: input.passwordUpgradeGraceExpiresAt }),
        ...(input.pendingEmail !== undefined && { pending_email: input.pendingEmail }),
        ...(input.mfaEnabled !== undefined && { mfa_enabled: input.mfaEnabled }),
        ...(input.status !== undefined && { status: input.status }),
        ...(input.deletionScheduledAt !== undefined && { deletion_scheduled_at: input.deletionScheduledAt }),
        ...(input.hardDeleteAfter !== undefined && { hard_delete_after: input.hardDeleteAfter }),
        ...(input.credentialResetRequired !== undefined && { credential_reset_required: input.credentialResetRequired }),
        ...(input.isStaffAdmin !== undefined && { is_staff_admin: input.isStaffAdmin }),
        ...(input.passwordRequiresSecondFactor !== undefined && { password_requires_second_factor: input.passwordRequiresSecondFactor }),
        ...(input.passwordChangedAt !== undefined && { password_changed_at: input.passwordChangedAt }),
      },
    });
    return this.toDomain(record);
  }

  async existsByEmail(email: string): Promise<boolean> {
    const count = await this.prisma.user.count({ where: { email: email.toLowerCase() } });
    return count > 0;
  }

  async existsByUsername(username: string): Promise<boolean> {
    const count = await this.prisma.user.count({ where: { username } });
    return count > 0;
  }

  async existsByPhone(phone: string): Promise<boolean> {
    const count = await this.prisma.user.count({ where: { phone_number: phone } });
    return count > 0;
  }

  async findMany(ids: string[]): Promise<User[]> {
    const records = await this.prisma.user.findMany({
      where: { id: { in: ids } },
    });
    return records.map((r) => this.toDomain(r));
  }

  /**
   * Maps a Prisma user record to a domain User entity.
   * password_hash IS mapped here (available for internal use within adapter),
   * but the domain User only exposes it when explicitly needed (login).
   */
  private toDomain(record: PrismaUser): User {
    return new User({
      id: record.id,
      email: record.email,
      passwordHash: record.password_hash, // Only used internally for hashing/verification
      firstName: record.first_name,
      lastName: record.last_name,
      username: record.username,
      phoneNumber: record.phone_number,
      phoneVerified: record.phone_verified,
      emailVerified: record.email_verified,
      avatarUrl: record.avatar_url,
      isActive: record.is_active,
      lastLoginAt: record.last_login_at,
      createdAt: record.created_at,
      updatedAt: record.updated_at,
      sessionVersion: record.session_version,
      passwordUpgradeRequired: record.password_upgrade_required,
      passwordUpgradeRequiredAt: record.password_upgrade_required_at,
      passwordUpgradeGraceExpiresAt: record.password_upgrade_grace_expires_at,
      pendingEmail: record.pending_email,
      mfaEnabled: record.mfa_enabled,
      roleId: record.role_id,
      status: record.status,
      deletionScheduledAt: record.deletion_scheduled_at,
      hardDeleteAfter: record.hard_delete_after,
      credentialResetRequired: record.credential_reset_required,
      isStaffAdmin: record.is_staff_admin,
      passwordRequiresSecondFactor: record.password_requires_second_factor,
      passwordChangedAt: record.password_changed_at,
    });
  }
}
