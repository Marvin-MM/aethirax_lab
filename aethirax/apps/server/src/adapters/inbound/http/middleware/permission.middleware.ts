import { ForbiddenError } from '../../../../shared/errors/index.js';
import type { RbacService } from '../../../../application/services/rbac.service.js';

export async function requirePermission(rbac: RbacService, userId: string, permission: string): Promise<void> {
  const effective = await rbac.resolveForUser(userId);
  if (effective.roleName === 'superadmin') return;
  if (!effective.permissions.includes(permission)) throw new ForbiddenError('Insufficient permissions');
}

export async function requireAnyPermission(rbac: RbacService, userId: string, permissions: readonly string[]): Promise<void> {
  const effective = await rbac.resolveForUser(userId);
  if (effective.roleName === 'superadmin') return;
  if (!permissions.some((permission) => effective.permissions.includes(permission))) {
    throw new ForbiddenError('Insufficient permissions');
  }
}
