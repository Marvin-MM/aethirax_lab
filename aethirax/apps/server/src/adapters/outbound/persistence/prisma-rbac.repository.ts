/**
 * Prisma implementation of IRbacRepository — auth-level roles & permissions.
 * The `RbacService` memoizes role→permission resolution on top of this, so the
 * per-request session-validation path never hits the DB for permissions.
 */
import type {
  IRbacRepository,
  RoleRecord,
  PermissionRecord,
  AdminUserRecord,
  ListUsersFilter,
  CreateAuditLogInput,
} from '../../../ports/outbound/index.js';
import type { PrismaClientType } from './prisma-client.js';
import type { Prisma, AuditActorType, AuditSeverity } from '../../../generated/prisma/client.js';

type RoleWithPerms = {
  id: string;
  name: string;
  description: string | null;
  is_system: boolean;
  created_at: Date;
  updated_at: Date;
  permissions: { permission: { key: string } }[];
};

function toRoleRecord(r: RoleWithPerms): RoleRecord {
  return {
    id: r.id,
    name: r.name,
    description: r.description,
    isSystem: r.is_system,
    permissions: r.permissions.map((p) => p.permission.key),
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export class PrismaRbacRepository implements IRbacRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  private roleInclude = { permissions: { include: { permission: { select: { key: true } } } } } as const;

  private async writeAudit(tx: Prisma.TransactionClient, audit: CreateAuditLogInput | undefined, change: Record<string, unknown>): Promise<void> {
    if (!audit) return;
    const metadata = JSON.parse(JSON.stringify({ ...(audit.metadata ?? {}), ...change })) as Prisma.InputJsonValue;
    await tx.auditLog.create({ data: {
      id: audit.id,
      user_id: audit.userId,
      event_type: audit.eventType as Prisma.AuditLogUncheckedCreateInput['event_type'],
      ip_address: audit.ipAddress,
      user_agent: audit.userAgent,
      actor_type: (audit.actorType ?? 'admin') as AuditActorType,
      severity: (audit.severity ?? 'warning') as AuditSeverity,
      metadata,
      ...(audit.requestId !== undefined && { request_id: audit.requestId }),
      ...(audit.serviceCallerIdentity !== undefined && { service_caller_identity: audit.serviceCallerIdentity }),
    } });
  }

  async upsertPermission(input: { key: string; description: string; category: string; isSystem: boolean }): Promise<PermissionRecord> {
    const p = await this.prisma.permission.upsert({
      where: { key: input.key },
      create: { key: input.key, description: input.description, category: input.category, is_system: input.isSystem },
      update: { description: input.description, category: input.category, is_system: input.isSystem },
    });
    return { id: p.id, key: p.key, description: p.description, category: p.category, isSystem: p.is_system };
  }

  async upsertRole(input: { name: string; description: string; isSystem: boolean }): Promise<RoleRecord> {
    const r = await this.prisma.role.upsert({
      where: { name: input.name },
      create: { name: input.name, description: input.description, is_system: input.isSystem },
      update: { description: input.description, is_system: input.isSystem },
      include: this.roleInclude,
    });
    return toRoleRecord(r as RoleWithPerms);
  }

  async setRolePermissions(roleId: string, permissionKeys: string[]): Promise<void> {
    const uniqueKeys = [...new Set(permissionKeys)];
    const perms = await this.prisma.permission.findMany({ where: { key: { in: uniqueKeys } }, select: { id: true, key: true } });
    if (perms.length !== uniqueKeys.length) {
      const found = new Set(perms.map((permission) => permission.key));
      throw new Error(`UNKNOWN_PERMISSIONS:${uniqueKeys.filter((key) => !found.has(key)).join(',')}`);
    }
    await this.prisma.$transaction([
      this.prisma.rolePermission.deleteMany({ where: { role_id: roleId } }),
      this.prisma.rolePermission.createMany({
        data: perms.map((p) => ({ role_id: roleId, permission_id: p.id })),
        skipDuplicates: true,
      }),
    ]);
  }

  async getRoleByName(name: string): Promise<RoleRecord | null> {
    const r = await this.prisma.role.findUnique({ where: { name }, include: this.roleInclude });
    return r ? toRoleRecord(r as RoleWithPerms) : null;
  }

  async promoteUsersToRoleByEmail(emails: string[], roleId: string): Promise<number> {
    if (emails.length === 0) return 0;
    const res = await this.prisma.user.updateMany({
      // Skip users already on this role, but a `NOT: { role_id }` alone would
      // exclude NULL role_id rows (SQL three-valued logic) — the exact users
      // we need to promote — so match NULL and different-role explicitly.
      where: { email: { in: emails, mode: 'insensitive' }, OR: [{ role_id: null }, { role_id: { not: roleId } }] },
      data: { role_id: roleId },
    });
    return res.count;
  }

  async promoteUsersToRoleById(userIds: string[], roleId: string): Promise<number> {
    if (userIds.length === 0) return 0;
    const res = await this.prisma.user.updateMany({
      where: { id: { in: userIds }, OR: [{ role_id: null }, { role_id: { not: roleId } }] },
      data: { role_id: roleId },
    });
    return res.count;
  }

  async listRolesWithPermissions(): Promise<RoleRecord[]> {
    const rows = await this.prisma.role.findMany({ include: this.roleInclude, orderBy: { name: 'asc' } });
    return rows.map((r) => toRoleRecord(r as RoleWithPerms));
  }

  async listPermissions(): Promise<PermissionRecord[]> {
    const rows = await this.prisma.permission.findMany({ orderBy: [{ category: 'asc' }, { key: 'asc' }] });
    return rows.map((p) => ({ id: p.id, key: p.key, description: p.description, category: p.category, isSystem: p.is_system }));
  }

  async createRole(input: { name: string; description: string; permissionKeys: string[] }, audit?: CreateAuditLogInput): Promise<RoleRecord> {
    const uniqueKeys = [...new Set(input.permissionKeys)];
    const role = await this.prisma.$transaction(async (tx) => {
      const permissions = await tx.permission.findMany({ where: { key: { in: uniqueKeys } }, select: { id: true, key: true } });
      if (permissions.length !== uniqueKeys.length) throw new Error('UNKNOWN_PERMISSIONS');
      const created = await tx.role.create({
        data: {
          name: input.name,
          description: input.description,
          is_system: false,
          permissions: { create: permissions.map((permission) => ({ permission_id: permission.id })) },
        },
        include: this.roleInclude,
      });
      const after = toRoleRecord(created as RoleWithPerms);
      await this.writeAudit(tx, audit, { targetType: 'role', targetId: after.id, before: null, after });
      return created;
    });
    return toRoleRecord(role as RoleWithPerms);
  }

  async updateRole(roleId: string, input: { description?: string; permissionKeys?: string[] }, audit?: CreateAuditLogInput): Promise<RoleRecord> {
    return this.prisma.$transaction(async (tx) => {
      const role = await tx.role.findUnique({ where: { id: roleId }, include: this.roleInclude });
      if (!role) throw new Error('ROLE_NOT_FOUND');
      if (role.is_system && input.permissionKeys !== undefined) throw new Error('SYSTEM_ROLE_IMMUTABLE');
      if (input.description !== undefined) await tx.role.update({ where: { id: roleId }, data: { description: input.description } });
      if (input.permissionKeys !== undefined) {
        const keys = [...new Set(input.permissionKeys)];
        const permissions = await tx.permission.findMany({ where: { key: { in: keys } }, select: { id: true } });
        if (permissions.length !== keys.length) throw new Error('UNKNOWN_PERMISSIONS');
        await tx.rolePermission.deleteMany({ where: { role_id: roleId } });
        await tx.rolePermission.createMany({ data: permissions.map((permission) => ({ role_id: roleId, permission_id: permission.id })) });
      }
      const updated = await tx.role.findUniqueOrThrow({ where: { id: roleId }, include: this.roleInclude });
      const before = toRoleRecord(role as RoleWithPerms);
      const after = toRoleRecord(updated as RoleWithPerms);
      await this.writeAudit(tx, audit, { targetType: 'role', targetId: roleId, before, after });
      return after;
    });
  }

  async deleteRole(roleId: string, audit?: CreateAuditLogInput): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      const beforeRow = await tx.role.findUnique({ where: { id: roleId }, include: this.roleInclude });
      if (!beforeRow) throw new Error('ROLE_NOT_FOUND');
      const userRole = await tx.role.findUnique({ where: { name: 'user' }, select: { id: true } });
      const reassignedUsers = await tx.user.updateMany({ where: { role_id: roleId }, data: { role_id: userRole?.id ?? null, session_version: { increment: 1 } } });
      await tx.role.delete({ where: { id: roleId } });
      await this.writeAudit(tx, audit, { targetType: 'role', targetId: roleId, before: toRoleRecord(beforeRow as RoleWithPerms), after: null, reassignedUsers: reassignedUsers.count });
    });
  }

  async listUsers(filter: ListUsersFilter): Promise<{ users: AdminUserRecord[]; total: number }> {
    const where: Record<string, unknown> = {};
    if (filter.roleId) where.role_id = filter.roleId;
    if (filter.search) {
      where.OR = [
        { email: { contains: filter.search, mode: 'insensitive' } },
        { first_name: { contains: filter.search, mode: 'insensitive' } },
        { last_name: { contains: filter.search, mode: 'insensitive' } },
      ];
    }
    const [rows, total] = await this.prisma.$transaction([
      this.prisma.user.findMany({
        where,
        include: { role: { select: { name: true } } },
        orderBy: { created_at: 'desc' },
        take: filter.limit,
        skip: filter.offset,
      }),
      this.prisma.user.count({ where }),
    ]);
    return {
      users: rows.map((u) => ({
        id: u.id,
        email: u.email,
        firstName: u.first_name,
        lastName: u.last_name,
        isActive: u.is_active,
        roleId: u.role_id,
        roleName: u.role?.name ?? 'user',
        createdAt: u.created_at,
        lastLoginAt: u.last_login_at,
      })),
      total,
    };
  }

  async getUserRoleId(userId: string): Promise<string | null> {
    const u = await this.prisma.user.findUnique({ where: { id: userId }, select: { role_id: true } });
    return u?.role_id ?? null;
  }

  async getUserEffectiveRole(userId: string): Promise<RoleRecord | null> {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      select: { role: { include: this.roleInclude } },
    });
    if (user?.role) return toRoleRecord(user.role as RoleWithPerms);
    return this.getRoleByName('user');
  }

  async getUserAdmin(userId: string): Promise<AdminUserRecord | null> {
    const u = await this.prisma.user.findUnique({ where: { id: userId }, include: { role: { select: { name: true } } } });
    if (!u) return null;
    return {
      id: u.id, email: u.email, firstName: u.first_name, lastName: u.last_name,
      isActive: u.is_active, roleId: u.role_id, roleName: u.role?.name ?? 'user',
      createdAt: u.created_at, lastLoginAt: u.last_login_at,
    };
  }

  async assignUserRole(userId: string, roleId: string, audit?: CreateAuditLogInput): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM users WHERE id = ${userId}::uuid FOR UPDATE`;
      const [target, nextRole] = await Promise.all([
        tx.user.findUnique({ where: { id: userId }, select: { role: { select: { name: true } } } }),
        tx.role.findUnique({ where: { id: roleId }, select: { name: true } }),
      ]);
      if (!target) throw new Error('USER_NOT_FOUND');
      if (!nextRole) throw new Error('ROLE_NOT_FOUND');
      if (target.role?.name === 'superadmin' && nextRole.name !== 'superadmin') {
        await tx.$queryRaw`SELECT id FROM roles WHERE name = 'superadmin' FOR UPDATE`;
        const activeSuperadmins = await tx.user.count({ where: { is_active: true, role: { name: 'superadmin' } } });
        if (activeSuperadmins <= 1) throw new Error('LAST_SUPERADMIN');
      }
      await tx.user.update({ where: { id: userId }, data: { role_id: roleId, session_version: { increment: 1 } } });
      await this.writeAudit(tx, audit, {
        targetType: 'user', targetId: userId,
        before: { roleName: target.role?.name ?? 'user' },
        after: { roleName: nextRole.name, roleId },
      });
    });
  }

  async setUserActive(userId: string, isActive: boolean, audit?: CreateAuditLogInput): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM users WHERE id = ${userId}::uuid FOR UPDATE`;
      const target = await tx.user.findUnique({ where: { id: userId }, select: { is_active: true, role: { select: { name: true } } } });
      if (!target) throw new Error('USER_NOT_FOUND');
      if (!isActive && target.role?.name === 'superadmin') {
        await tx.$queryRaw`SELECT id FROM roles WHERE name = 'superadmin' FOR UPDATE`;
        const activeSuperadmins = await tx.user.count({ where: { is_active: true, role: { name: 'superadmin' } } });
        if (activeSuperadmins <= 1) throw new Error('LAST_SUPERADMIN');
      }
      await tx.user.update({ where: { id: userId }, data: { is_active: isActive, session_version: { increment: 1 } } });
      await this.writeAudit(tx, audit, {
        targetType: 'user', targetId: userId,
        before: { isActive: target.is_active }, after: { isActive },
      });
    });
  }

  async countUsers(): Promise<number> {
    return this.prisma.user.count();
  }
}
