/**
 * Platform admin routes (superadmin / permission-gated).
 *
 * Mounted under /api/v1/admin. Every handler runs `requireAuth` and then
 * `requirePermission`, which resolves the caller's effective permissions from
 * the RbacService and throws ForbiddenError (403) when the required key is
 * missing. These endpoints are consumed by BOTH frontends' platform portals.
 *
 * CSRF + session derivation are applied globally in server.ts, so mutating
 * routes here need no extra wiring beyond the permission check.
 */
import Elysia from 'elysia';
import { z } from 'zod';
import { successResponse } from '../middleware/error-handler.js';
import { requireAuth, requireVerifiedEmail, type AuthContext } from '../middleware/session.middleware.js';
import { requireStepUp } from '../middleware/step-up.middleware.js';
import { requirePermission } from '../middleware/permission.middleware.js';
import { ForbiddenError, NotFoundError } from '../../../../shared/errors/index.js';
import type { RbacService } from '../../../../application/services/rbac.service.js';
import type { CreateAuditLogInput, IAuditLogRepository } from '../../../../ports/outbound/index.js';
import { AuditEventType, type AuditEventType as AuditEventTypeValue } from '../../../../shared/types/index.js';
import { resolveClientIp } from '../../../../shared/utils/client-ip.js';

interface AdminRoutesDeps {
  rbac: RbacService;
  auditRepo: IAuditLogRepository;
  isTrustedProxy: (ip: string) => boolean;
}

const getAuth = (ctx: unknown): AuthContext | null => (ctx as { auth: AuthContext | null }).auth;

interface AdminAuditContext {
  request: Request;
  server: { requestIP(request: Request): { address: string } | null } | null;
  requestId?: string;
}

const listUsersQuery = z.object({
  search: z.string().trim().min(1).optional(),
  roleId: z.string().uuid().optional(),
  limit: z.coerce.number().int().min(1).max(100).default(25),
  offset: z.coerce.number().int().min(0).default(0),
});

const assignRoleSchema = z.object({ role_id: z.string().uuid() });
const setStatusSchema = z.object({ is_active: z.boolean() });
const createRoleSchema = z.object({
  name: z.string().trim().min(2).max(50).regex(/^[a-z0-9_-]+$/, 'lowercase letters, digits, - and _ only'),
  description: z.string().trim().max(200).default(''),
  permission_keys: z.array(z.string()).default([]),
});
const updateRoleSchema = z.object({
  description: z.string().trim().max(200).optional(),
  permission_keys: z.array(z.string()).optional(),
});

const listAuditLogsQuery = z.object({
  severity: z.enum(['info', 'warning', 'critical']).optional(),
  eventType: z.string().trim().min(1).max(100).optional(),
  userId: z.string().uuid().optional(),
  limit: z.coerce.number().int().min(1).max(200).default(100),
  offset: z.coerce.number().int().min(0).default(0),
});

export function createAdminRoutes(deps: AdminRoutesDeps) {
  const { rbac, auditRepo } = deps;

  const auditInput = (ctx: AdminAuditContext, actorId: string, eventType: AuditEventTypeValue, metadata: Record<string, unknown> = {}): CreateAuditLogInput => ({
      id: crypto.randomUUID(), userId: actorId, eventType, actorType: 'admin', severity: 'warning',
      ipAddress: resolveClientIp({ request: ctx.request, server: ctx.server, isTrustedProxy: deps.isTrustedProxy }),
      userAgent: ctx.request.headers.get('user-agent') ?? '',
      requestId: ctx.requestId ?? ctx.request.headers.get('x-request-id') ?? crypto.randomUUID(), metadata,
    });

  return new Elysia({ prefix: '/admin' })
    // ---- Users -------------------------------------------------------------
    .get('/users', async (ctx) => {
      const { userId } = requireVerifiedEmail(requireAuth(getAuth(ctx)));
      await requirePermission(rbac, userId, 'platform.users.read');
      const q = listUsersQuery.parse(ctx.query);
      const result = await rbac.listUsers({
        limit: q.limit,
        offset: q.offset,
        ...(q.search !== undefined && { search: q.search }),
        ...(q.roleId !== undefined && { roleId: q.roleId }),
      });
      return successResponse(result);
    })

    .get('/users/:id', async (ctx) => {
      const { userId } = requireVerifiedEmail(requireAuth(getAuth(ctx)));
      await requirePermission(rbac, userId, 'platform.users.read');
      const user = await rbac.getUser(ctx.params.id);
      if (!user) throw new NotFoundError('User not found');
      return successResponse(user);
    })

    .post('/users/:id/role', async (ctx) => {
      const { userId } = requireStepUp(requireVerifiedEmail(requireAuth(getAuth(ctx))));
      await requirePermission(rbac, userId, 'platform.users.manage');
      const { role_id } = assignRoleSchema.parse(ctx.body);
      if (ctx.params.id === userId) throw new ForbiddenError('You cannot change your own platform role.');
      await rbac.assignUserRole(ctx.params.id, role_id, auditInput(ctx, userId, AuditEventType.ADMIN_USER_ROLE_CHANGED));
      return successResponse({ message: 'Role assigned.' });
    })

    .post('/users/:id/status', async (ctx) => {
      const { userId } = requireStepUp(requireVerifiedEmail(requireAuth(getAuth(ctx))));
      await requirePermission(rbac, userId, 'platform.users.manage');
      const { is_active } = setStatusSchema.parse(ctx.body);
      if (ctx.params.id === userId && !is_active) throw new ForbiddenError('You cannot deactivate your own account.');
      await rbac.setUserActive(ctx.params.id, is_active, auditInput(ctx, userId, AuditEventType.ADMIN_USER_STATUS_CHANGED));
      return successResponse({ message: is_active ? 'User activated.' : 'User deactivated.' });
    })

    // ---- Audit trail -------------------------------------------------------
    // The platform console's "System Logs" view. These are the immutable
    // audit_logs rows — every entry is something that actually happened.
    .get('/audit-logs', async (ctx) => {
      const { userId } = requireVerifiedEmail(requireAuth(getAuth(ctx)));
      await requirePermission(rbac, userId, 'platform.audit.read');
      const q = listAuditLogsQuery.parse(ctx.query);
      const result = await auditRepo.listRecent({
        limit: q.limit,
        offset: q.offset,
        ...(q.severity !== undefined && { severity: q.severity }),
        ...(q.eventType !== undefined && { eventType: q.eventType }),
        ...(q.userId !== undefined && { userId: q.userId }),
      });
      return successResponse(result);
    })

    // ---- Roles & permissions ----------------------------------------------
    .get('/roles', async (ctx) => {
      const { userId } = requireVerifiedEmail(requireAuth(getAuth(ctx)));
      await requirePermission(rbac, userId, 'platform.roles.read');
      return successResponse(await rbac.listRoles());
    })

    .get('/permissions', async (ctx) => {
      const { userId } = requireVerifiedEmail(requireAuth(getAuth(ctx)));
      await requirePermission(rbac, userId, 'platform.roles.read');
      return successResponse(await rbac.listPermissions());
    })

    .post('/roles', async (ctx) => {
      const { userId } = requireStepUp(requireVerifiedEmail(requireAuth(getAuth(ctx))));
      await requirePermission(rbac, userId, 'platform.roles.manage');
      const parsed = createRoleSchema.parse(ctx.body);
      const role = await rbac.createRole({
        name: parsed.name,
        description: parsed.description,
        permissionKeys: parsed.permission_keys,
      }, auditInput(ctx, userId, AuditEventType.ADMIN_ROLE_CREATED));
      ctx.set.status = 201;
      return successResponse(role);
    })

    .patch('/roles/:id', async (ctx) => {
      const { userId } = requireStepUp(requireVerifiedEmail(requireAuth(getAuth(ctx))));
      await requirePermission(rbac, userId, 'platform.roles.manage');
      const parsed = updateRoleSchema.parse(ctx.body);
      const role = await rbac.updateRole(ctx.params.id, {
        ...(parsed.description !== undefined && { description: parsed.description }),
        ...(parsed.permission_keys !== undefined && { permissionKeys: parsed.permission_keys }),
      }, auditInput(ctx, userId, AuditEventType.ADMIN_ROLE_UPDATED));
      return successResponse(role);
    })

    .delete('/roles/:id', async (ctx) => {
      const { userId } = requireStepUp(requireVerifiedEmail(requireAuth(getAuth(ctx))));
      await requirePermission(rbac, userId, 'platform.roles.manage');
      try {
        await rbac.deleteRole(ctx.params.id, auditInput(ctx, userId, AuditEventType.ADMIN_ROLE_DELETED));
      } catch (err) {
        if (err instanceof Error && err.message === 'SYSTEM_ROLE_IMMUTABLE') {
          throw new ForbiddenError('System roles cannot be deleted.');
        }
        throw err;
      }
      return successResponse({ message: 'Role deleted.' });
    });
}
