import { beforeEach, describe, expect, it } from 'bun:test';
import { createHealthRoutes } from '../../../src/adapters/inbound/http/routes/health.routes.js';
import { SafeAuditLogRepository, resetAuditFailureStatsForTests } from '../../../src/adapters/outbound/persistence/safe-audit-log.repository.js';
import { AuditEventType } from '../../../src/shared/types/index.js';
import type { HealthCheckUseCase } from '../../../src/application/use-cases/profile.use-cases.js';
import type { IAuditLogRepository, IEmailOutboxRepository } from '../../../src/ports/outbound/index.js';

describe('health routes', () => {
  beforeEach(() => {
    resetAuditFailureStatsForTests();
  });

  it('/health/status includes audit failure counters', async () => {
    const failingAuditRepo: IAuditLogRepository = {
      create: async () => {
        throw new Error('audit db unavailable');
      },
      findByUserId: async () => [],
      listRecent: async () => ({ items: [], total: 0 }),
    };
    await new SafeAuditLogRepository(failingAuditRepo).create({
      id: 'audit-1',
      userId: 'user-1',
      eventType: AuditEventType.LOGIN_FAILURE,
      ipAddress: '127.0.0.1',
      userAgent: 'test',
    });

    const app = createHealthRoutes({
      healthCheckUseCase: {
        execute: async () => ({
          healthy: true,
          redisOk: true,
          dbOk: true,
          circuitBreakers: {},
          degradedMode: false,
          rateLimiterFallbackActive: false,
        }),
      } as unknown as HealthCheckUseCase,
      serviceSecret: 'test-service-secret-at-least-32-characters',
      emailOutboxRepo: {
        getDeliveryStats: async () => ({ pendingSecurityEmails: 0, failedSecurityEmails: 0 }),
      } as unknown as IEmailOutboxRepository,
    });

    const response = await app.handle(new Request('http://localhost/health/status', {
      headers: { 'x-service-secret': 'test-service-secret-at-least-32-characters' },
    }));
    const body = await response.json() as { audit: { failedWrites: { total: number } } };

    expect(response.status).toBe(200);
    expect(body.audit.failedWrites.total).toBe(1);
  });
});
