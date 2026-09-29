/**
 * Health check routes.
 * - /health/live: simple liveness — is the process up?
 * - /health/ready: readiness — is the service ready to accept traffic?
 * - /health/status: detailed status (protected by SERVICE_SECRET header)
 */
import Elysia from 'elysia';
import { timingSafeEqual } from 'node:crypto';
import type { HealthCheckUseCase } from '../../../../application/use-cases/profile.use-cases.js';
import type { IEmailOutboxRepository } from '../../../../ports/outbound/index.js';
import { getAuditFailureStats } from '../../../../infrastructure/observability/audit-failure-stats.js';
import { getLegacyUsage } from '../../../../infrastructure/observability/legacy-usage.js';
import { activeVerificationKeys, type KeyLike } from '../../../../shared/crypto/key-ring.js';

interface HealthRoutesDeps {
  healthCheckUseCase: HealthCheckUseCase;
  serviceSecret: KeyLike;
  emailOutboxRepo: IEmailOutboxRepository;
}

export function createHealthRoutes(deps: HealthRoutesDeps) {
  return new Elysia({ prefix: '/health' })
    .get('/live', ({ set }) => {
      set.status = 200;
      return { status: 'alive', timestamp: new Date().toISOString() };
    })

    .get('/ready', async ({ set }) => {
      const status = await deps.healthCheckUseCase.execute();

      if (!status.healthy) {
        set.status = 503;
        return {
          status: 'not_ready',
          redis: status.redisOk ? 'ok' : 'error',
          db: status.dbOk ? 'ok' : 'error',
          degraded: status.degradedMode,
          timestamp: new Date().toISOString(),
        };
      }

      return {
        status: 'ready',
        redis: 'ok',
        db: 'ok',
        degraded: status.degradedMode,
        timestamp: new Date().toISOString(),
      };
    })

    .get('/status', async ({ request, set }) => {
      const secret = request.headers.get('x-service-secret');
      if (!secret || !activeVerificationKeys(deps.serviceSecret).some((key) => constantTimeEqual(secret, key.secret))) {
        set.status = 401;
        return { error: 'Unauthorized' };
      }

      const status = await deps.healthCheckUseCase.execute();
      const emailDelivery = deps.emailOutboxRepo.getDeliveryStats
        ? await deps.emailOutboxRepo.getDeliveryStats()
        : { pendingSecurityEmails: 0, failedSecurityEmails: 0, stuckSecurityEmails: 0 };
      return {
        ...status,
        emailDelivery: {
          ...emailDelivery,
          degraded: emailDelivery.pendingSecurityEmails > 25 || emailDelivery.failedSecurityEmails > 0 || emailDelivery.stuckSecurityEmails > 0,
        },
        audit: {
          failedWrites: getAuditFailureStats(),
        },
        legacyUsage: getLegacyUsage(),
        timestamp: new Date().toISOString(),
        uptime: process.uptime(),
        version: process.env['npm_package_version'] ?? '1.0.0',
      };
    });
}

function constantTimeEqual(a: string, b: string): boolean {
  const aBuf = Buffer.from(a);
  const bBuf = Buffer.from(b);
  if (aBuf.length !== bBuf.length) return false;
  return timingSafeEqual(aBuf, bBuf);
}
