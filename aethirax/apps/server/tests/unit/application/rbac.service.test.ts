/**
 * RbacService unit tests — seed/reconcile idempotency, promote-only superadmin
 * bootstrap, permission resolution, and role CRUD guarding of system roles.
 *
 * Uses an in-memory IRbacRepository fake whose promote methods faithfully model
 * the real "promote users whose role_id is NULL or differs" semantics, so the
 * promote-only guarantee is exercised end to end.
 */
import { describe, it, expect } from 'bun:test';
import { RbacService, DEFAULT_ROLES, PERMISSION_CATALOG, SUPERADMIN_ROLE, DEFAULT_ROLE } from '../../../src/application/services/rbac.service.js';
import type { IRbacRepository, RoleRecord, PermissionRecord, AdminUserRecord, ListUsersFilter } from '../../../src/ports/outbound/index.js';

interface FakeUser { id: string; email: string; roleId: string | null; isActive: boolean }

class FakeRbacRepo implements IRbacRepository {
  roles = new Map<string, RoleRecord>();
  perms = new Map<string, PermissionRecord>();
  users: FakeUser[] = [];
  private seq = 0;
  private id(prefix: string) { return `${prefix}-${++this.seq}`; }

  async upsertPermission(input: { key: string; description: string; category: string; isSystem: boolean }): Promise<PermissionRecord> {
    const existing = [...this.perms.values()].find((p) => p.key === input.key);
    const rec: PermissionRecord = existing ?? { id: this.id('perm'), key: input.key, description: input.description, category: input.category, isSystem: input.isSystem };
    this.perms.set(rec.id, rec);
    return rec;
  }
  async upsertRole(input: { name: string; description: string; isSystem: boolean }): Promise<RoleRecord> {
    const existing = [...this.roles.values()].find((r) => r.name === input.name);
    const rec: RoleRecord = existing
      ? { ...existing, description: input.description, isSystem: input.isSystem }
      : { id: this.id('role'), name: input.name, description: input.description, isSystem: input.isSystem, permissions: [], createdAt: new Date(), updatedAt: new Date() };
    this.roles.set(rec.id, rec);
    return rec;
  }
  async setRolePermissions(roleId: string, permissionKeys: string[]): Promise<void> {
    const r = this.roles.get(roleId);
    if (r) this.roles.set(roleId, { ...r, permissions: [...permissionKeys] });
  }
  async getRoleByName(name: string): Promise<RoleRecord | null> {
    return [...this.roles.values()].find((r) => r.name === name) ?? null;
  }
  async promoteUsersToRoleByEmail(emails: string[], roleId: string): Promise<number> {
    const set = new Set(emails.map((e) => e.toLowerCase()));
    let n = 0;
    for (const u of this.users) {
      if (set.has(u.email.toLowerCase()) && u.roleId !== roleId) { u.roleId = roleId; n++; }
    }
    return n;
  }
  async promoteUsersToRoleById(userIds: string[], roleId: string): Promise<number> {
    const set = new Set(userIds.map((i) => i.toLowerCase()));
    let n = 0;
    for (const u of this.users) {
      if (set.has(u.id.toLowerCase()) && u.roleId !== roleId) { u.roleId = roleId; n++; }
    }
    return n;
  }
  async listRolesWithPermissions(): Promise<RoleRecord[]> { return [...this.roles.values()]; }
  async listPermissions(): Promise<PermissionRecord[]> { return [...this.perms.values()]; }
  async createRole(input: { name: string; description: string; permissionKeys: string[] }): Promise<RoleRecord> {
    const rec: RoleRecord = { id: this.id('role'), name: input.name, description: input.description, isSystem: false, permissions: [...input.permissionKeys], createdAt: new Date(), updatedAt: new Date() };
    this.roles.set(rec.id, rec);
    return rec;
  }
  async updateRole(roleId: string, input: { description?: string; permissionKeys?: string[] }): Promise<RoleRecord> {
    const r = this.roles.get(roleId);
    if (!r) throw new Error('NOT_FOUND');
    const next: RoleRecord = { ...r, ...(input.description !== undefined ? { description: input.description } : {}), ...(input.permissionKeys !== undefined ? { permissions: [...input.permissionKeys] } : {}) };
    this.roles.set(roleId, next);
    return next;
  }
  async deleteRole(roleId: string): Promise<void> { this.roles.delete(roleId); }
  async getUserRoleId(userId: string): Promise<string | null> { return this.users.find((u) => u.id === userId)?.roleId ?? null; }
  async getUserEffectiveRole(userId: string): Promise<RoleRecord | null> {
    const roleId = await this.getUserRoleId(userId);
    return roleId ? this.roles.get(roleId) ?? null : this.getRoleByName('user');
  }
  async listUsers(_filter: ListUsersFilter): Promise<{ users: AdminUserRecord[]; total: number }> { return { users: [], total: 0 }; }
  async getUserAdmin(_userId: string): Promise<AdminUserRecord | null> { return null; }
  async assignUserRole(userId: string, roleId: string): Promise<void> { const u = this.users.find((x) => x.id === userId); if (u) u.roleId = roleId; }
  async setUserActive(userId: string, isActive: boolean): Promise<void> { const u = this.users.find((x) => x.id === userId); if (u) u.isActive = isActive; }
  async countUsers(): Promise<number> { return this.users.length; }
}

describe('RbacService', () => {
  it('seeds the full permission catalog and default roles (idempotent)', async () => {
    const repo = new FakeRbacRepo();
    const svc = new RbacService(repo, { emails: ['ops@apextest.local'], userIds: [] });
    await svc.seedAndReconcile();
    await svc.seedAndReconcile(); // second run must not duplicate

    expect(repo.perms.size).toBe(PERMISSION_CATALOG.length);
    expect(repo.roles.size).toBe(DEFAULT_ROLES.length);
    const superadmin = await repo.getRoleByName(SUPERADMIN_ROLE);
    expect(superadmin?.permissions.length).toBe(PERMISSION_CATALOG.length);
    const user = await repo.getRoleByName(DEFAULT_ROLE);
    expect(user?.permissions).toEqual([]);
  });

  it('promotes an allowlisted user with a NULL role, and never demotes', async () => {
    const repo = new FakeRbacRepo();
    // ops@apextest.local is on SUPERADMIN_EMAILS in the test env.
    repo.users.push({ id: 'u-null', email: 'ops@apextest.local', roleId: null, isActive: true });
    repo.users.push({ id: 'u-plain', email: 'someone@else.test', roleId: null, isActive: true });
    const svc = new RbacService(repo, { emails: ['ops@apextest.local'], userIds: [] });

    const { promoted } = await svc.seedAndReconcile();
    const superadmin = await repo.getRoleByName(SUPERADMIN_ROLE);

    expect(promoted).toBe(1);
    expect(repo.users.find((u) => u.id === 'u-null')?.roleId).toBe(superadmin!.id);
    expect(repo.users.find((u) => u.id === 'u-plain')?.roleId).toBeNull();

    // Re-running is a no-op (already superadmin) — promote-only, never demote.
    const second = await svc.seedAndReconcile();
    expect(second.promoted).toBe(0);
  });

  it('resolves role name + permissions from a role id, defaulting to user', async () => {
    const repo = new FakeRbacRepo();
    const svc = new RbacService(repo);
    await svc.seedAndReconcile();
    const admin = await repo.getRoleByName('admin');

    const resolved = await svc.resolve(admin!.id);
    expect(resolved.roleName).toBe('admin');
    expect(resolved.permissions).toContain('payment.platform.admin');

    const fallback = await svc.resolve(null);
    expect(fallback.roleName).toBe(DEFAULT_ROLE);
    expect(fallback.permissions).toEqual([]);
  });

  it('assigns superadmin to an allowlisted new signup, else the default role', async () => {
    const repo = new FakeRbacRepo();
    const svc = new RbacService(repo, { emails: ['ops@apextest.local'], userIds: [] });
    await svc.seedAndReconcile();
    const superadmin = await repo.getRoleByName(SUPERADMIN_ROLE);
    const user = await repo.getRoleByName(DEFAULT_ROLE);

    expect(await svc.roleIdForNewUser('ops@apextest.local')).toBe(superadmin!.id);
    expect(await svc.roleIdForNewUser('random@nobody.test')).toBe(user!.id);
  });

  it('blocks permission changes on system roles but allows custom role edits', async () => {
    const repo = new FakeRbacRepo();
    const svc = new RbacService(repo);
    await svc.seedAndReconcile();
    const support = await repo.getRoleByName('support');
    const before = [...support!.permissions];

    // System role: permission changes are rejected (curated set preserved).
    await expect(svc.updateRole(support!.id, { permissionKeys: ['platform.users.manage'] })).rejects.toMatchObject({ code: 'FORBIDDEN' });
    expect((await repo.getRoleByName('support'))!.permissions.sort()).toEqual(before.sort());

    // Custom role: edits apply.
    const custom = await svc.createRole({ name: 'ops-lite', description: 'x', permissionKeys: ['platform.orgs.read'] });
    await svc.updateRole(custom.id, { permissionKeys: ['platform.orgs.read', 'platform.audit.read'] });
    expect(repo.roles.get(custom.id)!.permissions.sort()).toEqual(['platform.audit.read', 'platform.orgs.read']);
  });

  it('refuses to delete a system role but deletes a custom one', async () => {
    const repo = new FakeRbacRepo();
    const svc = new RbacService(repo);
    await svc.seedAndReconcile();
    const superadmin = await repo.getRoleByName(SUPERADMIN_ROLE);

    await expect(svc.deleteRole(superadmin!.id)).rejects.toThrow('SYSTEM_ROLE_IMMUTABLE');

    const custom = await svc.createRole({ name: 'temp', description: '', permissionKeys: [] });
    await svc.deleteRole(custom.id);
    expect(repo.roles.has(custom.id)).toBe(false);
  });
});
