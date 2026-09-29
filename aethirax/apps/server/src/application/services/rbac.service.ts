/**
 * RbacService — the application-level home of auth-level roles & permissions.
 *
 * - Owns the DEFAULT permission catalog + default roles, seeded/reconciled on
 *   startup (idempotent) so a fresh DB always has `superadmin/admin/support/user`.
 * - Bootstraps superadmins from SUPERADMIN_EMAILS (promote-only).
 * - Memoizes role→permission resolution so the session-validation hot path and
 *   the requirePermission middleware never hit the DB.
 */
import type { IRbacRepository, RoleRecord, PermissionRecord, AdminUserRecord, ListUsersFilter, CreateAuditLogInput } from '../../ports/outbound/index.js';
import { getSuperadminEmails, getSuperadminUserIds } from '../../infrastructure/config/env.js';
import { ConflictError, ForbiddenError, NotFoundError, ValidationError } from '../../shared/errors/index.js';

export const DEFAULT_ROLE = 'user';
export const SUPERADMIN_ROLE = 'superadmin';

/** The seeded permission catalog. Keys are stable contracts consumed by downstream services. */
export const PERMISSION_CATALOG: Array<{ key: string; description: string; category: string }> = [
  { key: 'platform.users.read', description: 'View platform users', category: 'Users' },
  { key: 'platform.users.manage', description: 'Manage users — assign roles, activate/deactivate', category: 'Users' },
  { key: 'platform.roles.read', description: 'View roles & permissions', category: 'Roles' },
  { key: 'platform.roles.manage', description: 'Create and edit roles and their permissions', category: 'Roles' },
  { key: 'platform.orgs.read', description: 'View organizations & businesses across services', category: 'Organizations' },
  { key: 'payment.platform.admin', description: 'Legacy product permission (payments platform operations)', category: 'Payments' },
  { key: 'financial.platform.admin', description: 'Legacy product permission (financial platform operations)', category: 'Financial' },
  { key: 'platform.audit.read', description: 'View platform audit logs', category: 'Audit' },
  { key: 'payment.platform.dashboard.read', description: 'View the payment platform dashboard', category: 'Payments' },
  { key: 'payment.platform.organizations.read', description: 'View payment organizations', category: 'Payments' },
  { key: 'payment.platform.organizations.manage', description: 'Manage payment organizations', category: 'Payments' },
  { key: 'payment.platform.compliance.read', description: 'View payment compliance data', category: 'Payments' },
  { key: 'payment.platform.compliance.manage', description: 'Manage payment compliance operations', category: 'Payments' },
  { key: 'payment.platform.data_protection.read', description: 'View payment data-protection data', category: 'Payments' },
  { key: 'payment.platform.data_protection.manage', description: 'Manage payment data-protection operations', category: 'Payments' },
  { key: 'payment.platform.treasury.read', description: 'View payment treasury data', category: 'Payments' },
  { key: 'payment.platform.treasury.manage', description: 'Manage payment treasury operations', category: 'Payments' },
  { key: 'payment.platform.providers.read', description: 'View payment providers', category: 'Payments' },
  { key: 'payment.platform.providers.manage', description: 'Manage payment providers', category: 'Payments' },
  { key: 'payment.platform.operations.read', description: 'View payment operations', category: 'Payments' },
  { key: 'payment.platform.operations.manage', description: 'Manage payment operations', category: 'Payments' },
  { key: 'payment.platform.reconciliation.read', description: 'View platform reconciliation', category: 'Payments' },
  { key: 'payment.platform.reconciliation.manage', description: 'Manage platform reconciliation', category: 'Payments' },
  { key: 'payment.platform.audit.read', description: 'View payment platform audit data', category: 'Payments' },
  { key: 'financial.platform.dashboard.read', description: 'View the financial platform dashboard', category: 'Financial' },
  { key: 'financial.platform.organizations.read', description: 'View financial organizations', category: 'Financial' },
  { key: 'financial.platform.organizations.manage', description: 'Manage financial organizations', category: 'Financial' },
  { key: 'financial.platform.audit.read', description: 'View financial platform audit data', category: 'Financial' },
  { key: 'financial.platform.support.read', description: 'View financial support data', category: 'Financial' },
  { key: 'financial.platform.support.manage', description: 'Manage financial support operations', category: 'Financial' },
];

export const LEGACY_PERMISSION_EXPANSIONS: Readonly<Record<string, readonly string[]>> = {
  'payment.platform.admin': PERMISSION_CATALOG.filter((p) => p.key.startsWith('payment.platform.') && p.key !== 'payment.platform.admin').map((p) => p.key),
  'financial.platform.admin': PERMISSION_CATALOG.filter((p) => p.key.startsWith('financial.platform.') && p.key !== 'financial.platform.admin').map((p) => p.key),
};

export function expandPermissions(keys: readonly string[]): string[] {
  const expanded = new Set(keys);
  for (const key of keys) for (const implied of LEGACY_PERMISSION_EXPANSIONS[key] ?? []) expanded.add(implied);
  return [...expanded];
}

const ALL_KEYS = PERMISSION_CATALOG.map((p) => p.key);

/** Default roles → permission keys. `superadmin`/`user` are immutable (is_system). */
export const DEFAULT_ROLES: Array<{ name: string; description: string; isSystem: boolean; permissions: string[] }> = [
  { name: SUPERADMIN_ROLE, description: 'Full platform access', isSystem: true, permissions: ALL_KEYS },
  {
    name: 'admin',
    description: 'Platform administrator',
    isSystem: true,
    permissions: ['platform.users.read', 'platform.users.manage', 'platform.roles.read', 'platform.orgs.read', 'payment.platform.admin', 'financial.platform.admin', 'platform.audit.read'],
  },
  { name: 'support', description: 'Read-only platform support', isSystem: true, permissions: ['platform.users.read', 'platform.roles.read', 'platform.orgs.read', 'platform.audit.read'] },
  { name: DEFAULT_ROLE, description: 'Standard user — no platform access', isSystem: true, permissions: [] },
];

export interface ResolvedRole {
  roleName: string;
  permissions: string[];
}

export class RbacService {
  private byId = new Map<string, RoleRecord>();
  private byName = new Map<string, RoleRecord>();
  private loaded = false;

  constructor(
    private readonly repo: IRbacRepository,
    private readonly bootstrapAllowlist: { emails: string[]; userIds: string[] } = {
      emails: getSuperadminEmails(),
      userIds: getSuperadminUserIds(),
    },
    private readonly hooks: {
      /**
       * Called after a user's status or role change is committed.
       * `revokeSessions` is true for deactivation and role changes: the
       * repository bumps the durable `users.session_version`, and the hook
       * bumps the Redis counter (the one validation reads) and revokes
       * sessions. The hook also invalidates cached account state.
       */
      onAccountStateChanged?: (userId: string, options: { revokeSessions: boolean }) => Promise<void>;
    } = {},
  ) {}

  /** Idempotent: seed catalog + default roles, then promote configured superadmins. */
  async seedAndReconcile(): Promise<{ promoted: number }> {
    for (const p of PERMISSION_CATALOG) {
      await this.repo.upsertPermission({ ...p, isSystem: true });
    }
    for (const r of DEFAULT_ROLES) {
      const role = await this.repo.upsertRole({ name: r.name, description: r.description, isSystem: r.isSystem });
      await this.repo.setRolePermissions(role.id, r.permissions);
    }
    await this.refresh();

    const superadmin = this.byName.get(SUPERADMIN_ROLE);
    let promoted = 0;
    if (superadmin) {
      promoted += await this.repo.promoteUsersToRoleByEmail(this.bootstrapAllowlist.emails, superadmin.id);
      promoted += await this.repo.promoteUsersToRoleById(this.bootstrapAllowlist.userIds, superadmin.id);
    }
    return { promoted };
  }

  async refresh(): Promise<void> {
    const roles = await this.repo.listRolesWithPermissions();
    this.byId = new Map(roles.map((r) => [r.id, r]));
    this.byName = new Map(roles.map((r) => [r.name, r]));
    this.loaded = true;
  }

  private async ensureLoaded(): Promise<void> {
    if (!this.loaded) await this.refresh();
  }

  /** Resolve a user's effective role name + permissions from their role_id (null → default `user`). */
  async resolve(roleId: string | null | undefined): Promise<ResolvedRole> {
    await this.ensureLoaded();
    const role = (roleId && this.byId.get(roleId)) || this.byName.get(DEFAULT_ROLE);
    return { roleName: role?.name ?? DEFAULT_ROLE, permissions: expandPermissions(role?.permissions ?? []) };
  }

  /** Resolve role + permissions by user id (fetches the user's role_id). Used by the gRPC session path. */
  async resolveForUser(userId: string): Promise<ResolvedRole> {
    const role = await this.repo.getUserEffectiveRole(userId);
    return { roleName: role?.name ?? DEFAULT_ROLE, permissions: expandPermissions(role?.permissions ?? []) };
  }

  /** The role_id to assign a NEW user at signup (superadmin if allowlisted, else default). */
  async roleIdForNewUser(email: string, userId?: string): Promise<string | null> {
    await this.ensureLoaded();
    const isSeed = this.bootstrapAllowlist.emails.some((entry) => entry.toLowerCase() === email.toLowerCase())
      || (userId ? this.bootstrapAllowlist.userIds.some((entry) => entry.toLowerCase() === userId.toLowerCase()) : false);
    const role = isSeed ? this.byName.get(SUPERADMIN_ROLE) : this.byName.get(DEFAULT_ROLE);
    return role?.id ?? null;
  }

  // ---- admin operations (invalidate cache on mutation) ----------------------
  listRoles(): Promise<RoleRecord[]> { return this.repo.listRolesWithPermissions(); }
  listPermissions(): Promise<PermissionRecord[]> { return this.repo.listPermissions(); }

  async createRole(input: { name: string; description: string; permissionKeys: string[] }, audit?: CreateAuditLogInput): Promise<RoleRecord> {
    this.assertKnownPermissionKeys(input.permissionKeys);
    const r = await this.repo.createRole(input, audit).catch((error: unknown) => {
      if ((error as { code?: string }).code === 'P2002') throw new ConflictError('A role with this name already exists.');
      throw error;
    });
    await this.refresh();
    return r;
  }
  async updateRole(roleId: string, input: { description?: string; permissionKeys?: string[] }, audit?: CreateAuditLogInput): Promise<RoleRecord> {
    await this.ensureLoaded();
    const existing = this.byId.get(roleId);
    if (!existing) throw new NotFoundError('Role');
    if (existing.isSystem && input.permissionKeys !== undefined) throw new ForbiddenError('System role permissions are immutable.');
    if (input.permissionKeys) this.assertKnownPermissionKeys(input.permissionKeys);
    const r = await this.repo.updateRole(roleId, input, audit);
    await this.refresh();
    return r;
  }
  async deleteRole(roleId: string, audit?: CreateAuditLogInput): Promise<void> {
    await this.ensureLoaded();
    const existing = this.byId.get(roleId);
    if (existing?.isSystem) throw new Error('SYSTEM_ROLE_IMMUTABLE');
    await this.repo.deleteRole(roleId, audit);
    await this.refresh();
  }

  listUsers(filter: ListUsersFilter): Promise<{ users: AdminUserRecord[]; total: number }> { return this.repo.listUsers(filter); }
  getUser(userId: string): Promise<AdminUserRecord | null> { return this.repo.getUserAdmin(userId); }
  async assignUserRole(userId: string, roleId: string, audit?: CreateAuditLogInput): Promise<void> {
    await this.translateAdminInvariant(() => this.repo.assignUserRole(userId, roleId, audit));
    await this.hooks.onAccountStateChanged?.(userId, { revokeSessions: true });
  }
  async setUserActive(userId: string, isActive: boolean, audit?: CreateAuditLogInput): Promise<void> {
    await this.translateAdminInvariant(() => this.repo.setUserActive(userId, isActive, audit));
    await this.hooks.onAccountStateChanged?.(userId, { revokeSessions: !isActive });
  }

  private assertKnownPermissionKeys(keys: readonly string[]): void {
    const known = new Set(PERMISSION_CATALOG.map((permission) => permission.key));
    const unknown = [...new Set(keys)].filter((key) => !known.has(key));
    if (unknown.length) throw new ValidationError('One or more permission keys are invalid.', { unknown });
  }

  private async translateAdminInvariant(operation: () => Promise<void>): Promise<void> {
    try {
      await operation();
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      if (message === 'LAST_SUPERADMIN') throw new ForbiddenError('The last active superadmin cannot be removed or deactivated.');
      if (message === 'USER_NOT_FOUND') throw new NotFoundError('User');
      if (message === 'ROLE_NOT_FOUND') throw new NotFoundError('Role');
      throw error;
    }
  }
}
