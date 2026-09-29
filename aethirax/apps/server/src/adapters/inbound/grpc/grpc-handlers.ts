/**
 * gRPC handler implementations — wired from container use cases.
 * This is the inbound adapter that bridges gRPC calls to application use cases.
 */
import { AuditEventType } from '../../../shared/types/index.js';
import type { Container } from '../../../infrastructure/container.js';
import type { GrpcHandlers } from './grpc-server.js';
import { AuthSessionStoreUnavailableError } from '../../../shared/errors/index.js';
import { toPublicUser } from '../../../application/mappers/public-user.mapper.js';

export function createGrpcHandlers(container: Container): GrpcHandlers {
  return {
    async validateSession(sessionId, ipAddress, userAgent) {
      try {
        const result = await container.validateSessionUseCase.execute({
          sessionId,
          ipAddress,
          userAgent,
        });

        return {
          valid: result.valid,
          userId: result.userId ?? '',
          email: result.email ?? '',
          emailVerified: result.emailVerified ?? false,
          errorCode: result.errorCode ?? '',
        };
      } catch (err) {
        // No fallback authentication path exists. Redis unreachable means
        // the session cannot be resolved, so the caller is told plainly.
        if (err instanceof AuthSessionStoreUnavailableError) {
          return { valid: false, userId: '', email: '', emailVerified: false, errorCode: 'SESSION_STORE_UNAVAILABLE' };
        }
        throw err;
      }
    },

    async validateSessionCookie(signedCookieValue, _ipAddress, _userAgent) {
      try {
        const r = await container.validateSessionCookieUseCase.execute(signedCookieValue);
        const session = r.valid ? r.session : undefined;
        const account = session ? await container.accountStateService.get(session.userId) : null;
        const accountValid = !!session && account?.isActive === true;
        const rbac = accountValid && account ? { roleName: account.roleName, permissions: account.permissions } : { roleName: 'user', permissions: [] as string[] };
        const authn = session?.authentication;
        return {
          valid: accountValid,
          userId: session?.userId ?? '',
          email: session?.email ?? '',
          emailVerified: session?.emailVerified ?? false,
          role: rbac.roleName,
          permissions: rbac.permissions,
          // Legacy numeric AAL derived from the session's acr.
          aal: authn?.aal ?? 1,
          mfaSatisfied: authn?.aal === 2,
          authTime: authn?.authTime.toISOString() ?? '',
          sessionCreatedAt: session?.createdAt.toISOString() ?? '',
          sessionExpiresAt: session?.idleExpiresAt.toISOString() ?? '',
          lastStepUpAt: authn?.lastStepUpAt?.toISOString() ?? '',
          errorCode: accountValid ? '' : (session ? 'ACCOUNT_DEACTIVATED' : (r.errorCode ?? '')),
        };
      } catch (err) {
        if (err instanceof AuthSessionStoreUnavailableError) {
          return {
            valid: false, userId: '', email: '', emailVerified: false, role: 'user', permissions: [], aal: 0, mfaSatisfied: false,
            authTime: '', sessionCreatedAt: '', sessionExpiresAt: '', lastStepUpAt: '',
            errorCode: 'SESSION_STORE_UNAVAILABLE',
          };
        }
        throw err;
      }
    },

    async getUserById(userId) {
      const profile = await container.getProfileUseCase.execute(userId).catch(() => null);
      if (!profile) {
        return { found: false };
      }
      return {
        found: true,
        user: {
          userId: profile.id,
          email: profile.email,
          firstName: profile.firstName,
          lastName: profile.lastName,
          username: profile.username ?? '',
          phoneNumber: profile.phoneNumber ?? '',
          phoneVerified: profile.phoneVerified,
          emailVerified: profile.emailVerified,
          avatarUrl: profile.avatarUrl ?? '',
          isActive: profile.isActive,
          createdAt: profile.createdAt.toISOString(),
          lastLoginAt: profile.lastLoginAt?.toISOString() ?? '',
        },
      };
    },

    async getUserByEmail(email) {
      const { getPrismaClient } = await import('../../../adapters/outbound/persistence/prisma-client.js');
      const { PrismaUserRepository } = await import('../../../adapters/outbound/persistence/prisma-user.repository.js');
      const userRepo = new PrismaUserRepository(getPrismaClient());
      const user = await userRepo.findByEmail(email);
      if (!user) {
        return { found: false };
      }
      // Route through toPublicUser so password_hash and any future sensitive
      // field can never leak here just because a new column was added.
      const profile = toPublicUser(user);
      return {
        found: true,
        user: {
          userId: profile.id,
          email: profile.email,
          firstName: profile.firstName,
          lastName: profile.lastName,
          username: profile.username ?? '',
          phoneNumber: profile.phoneNumber ?? '',
          phoneVerified: profile.phoneVerified,
          emailVerified: profile.emailVerified,
          avatarUrl: profile.avatarUrl ?? '',
          isActive: profile.isActive,
          createdAt: profile.createdAt.toISOString(),
          lastLoginAt: profile.lastLoginAt?.toISOString() ?? '',
        },
      };
    },

    async batchGetUsers(userIds) {
      const profiles = await Promise.allSettled(
        userIds.map((id) => container.getProfileUseCase.execute(id)),
      );
      const users = profiles
        .filter((r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof container.getProfileUseCase.execute>>> => r.status === 'fulfilled')
        .map((r) => r.value)
        .map((profile) => ({
          userId: profile.id,
          email: profile.email,
          firstName: profile.firstName,
          lastName: profile.lastName,
          username: profile.username ?? '',
          phoneNumber: profile.phoneNumber ?? '',
          phoneVerified: profile.phoneVerified,
          emailVerified: profile.emailVerified,
          avatarUrl: profile.avatarUrl ?? '',
          isActive: profile.isActive,
          createdAt: profile.createdAt.toISOString(),
          lastLoginAt: profile.lastLoginAt?.toISOString() ?? '',
        }));
      return { users };
    },

    async invalidateSession(sessionId, callerIdentity) {
      try {
        // `session_id` is the session secret (legacy callers) or, for callers
        // that only know it, the public session handle.
        const session = await container.sessionService.findBySecretOrHandle(sessionId);
        if (!session) {
          return { success: false, errorCode: 'SESSION_NOT_FOUND' };
        }
        await container.sessionService.revoke(session.handle, 'service_revoked');
        void container.auditRepo.create({
          id: crypto.randomUUID(),
          userId: session.userId,
          eventType: AuditEventType.SESSION_REVOKED,
          ipAddress: 'grpc',
          userAgent: 'grpc',
          actorType: 'service',
          ...(callerIdentity && { serviceCallerIdentity: callerIdentity }),
        });
        return { success: true, errorCode: '' };
      } catch (err) {
        if (err instanceof AuthSessionStoreUnavailableError) {
          return { success: false, errorCode: 'SESSION_STORE_UNAVAILABLE' };
        }
        return { success: false, errorCode: 'INTERNAL_ERROR' };
      }
    },

    async invalidateAllUserSessions(userId, callerIdentity) {
      try {
        const revokedCount = await container.logoutAllUseCase.execute({
          sessionHandle: '',
          userId,
          ipAddress: 'grpc',
          userAgent: 'grpc',
          serviceCaller: { identity: callerIdentity },
        });
        return { success: true, revokedCount };
      } catch {
        return { success: false, revokedCount: 0 };
      }
    },

    async healthCheck() {
      return container.healthCheckUseCase.execute();
    },
  };
}
