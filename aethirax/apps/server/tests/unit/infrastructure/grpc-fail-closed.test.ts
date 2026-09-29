/**
 * Priority 1: gRPC ValidateSession must fail closed when the session store
 * is unavailable — no JWT fallback, no INTERNAL grpc error masking the
 * specific reason. Downstream services need the
 * SESSION_STORE_UNAVAILABLE error_code to map to a 503, not treat it as an
 * ordinary invalid-session response.
 */
import { describe, test, expect } from 'bun:test';
import { createGrpcHandlers } from '../../../src/adapters/inbound/grpc/grpc-handlers.js';
import { ValidateSessionUseCase, HealthCheckUseCase } from '../../../src/application/use-cases/profile.use-cases.js';
import { AuthSessionStoreUnavailableError } from '../../../src/shared/errors/index.js';
import type { Container } from '../../../src/infrastructure/container.js';
import { SessionService } from '../../../src/contexts/session/application/session.service.js';
import { DEFAULT_SESSION_CLASS_POLICY } from '../../../src/contexts/session/domain/session-class.js';
import { UaParserDeviceParser } from '../../../src/contexts/session/adapters/device-parser.js';
import { noGeoIp } from '../../../src/contexts/session/adapters/geoip.js';
import type { ISsoSessionStore } from '../../../src/contexts/session/ports/sso-session-store.port.js';
import type { AccountStateService } from '../../../src/application/services/account-state.service.js';

/** A session service whose store behaves like Redis behind an OPEN breaker. */
function unavailableSessionService(): SessionService {
  const store = new Proxy({} as ISsoSessionStore, {
    get: () => async () => { throw new AuthSessionStoreUnavailableError(); },
  });
  return new SessionService(store, DEFAULT_SESSION_CLASS_POLICY, {
    loadDurableVersion: async () => 0, device: new UaParserDeviceParser(), geo: noGeoIp, migrateLegacyRecords: true,
  });
}

function buildContainerStub(sessionService: SessionService): Container {
  const accountState = { get: async () => ({ isActive: true, roleName: 'user', permissions: [] }) } as unknown as AccountStateService;
  const validateSessionUseCase = new ValidateSessionUseCase(sessionService, accountState);
  const healthCheckUseCase = new HealthCheckUseCase(
    async () => false, // redis down
    async () => true,
    () => ({ redis: 'OPEN' }),
    () => true,
  );

  return {
    sessionService,
    validateSessionUseCase,
    healthCheckUseCase,
  } as unknown as Container;
}

describe('gRPC handlers (Priority 1: fail closed)', () => {
  test('validateSession returns SESSION_STORE_UNAVAILABLE instead of throwing or falling back', async () => {
    const handlers = createGrpcHandlers(buildContainerStub(unavailableSessionService()));

    const result = await handlers.validateSession('S'.repeat(43), '1.2.3.4', 'ua');

    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe('SESSION_STORE_UNAVAILABLE');
  });

  test('invalidateSession returns SESSION_STORE_UNAVAILABLE rather than INTERNAL_ERROR when Redis is down', async () => {
    const handlers = createGrpcHandlers(buildContainerStub(unavailableSessionService()));

    const result = await handlers.invalidateSession('S'.repeat(43), null);

    expect(result.success).toBe(false);
    expect(result.errorCode).toBe('SESSION_STORE_UNAVAILABLE');
  });

  test('HealthCheckUseCase reports unhealthy whenever Redis is not reachable, regardless of circuit state', async () => {
    const healthCheck = new HealthCheckUseCase(
      async () => false,
      async () => true,
      () => ({ redis: 'OPEN' }),
      () => true,
    );

    const status = await healthCheck.execute();

    expect(status.healthy).toBe(false);
    expect(status.redisOk).toBe(false);
  });
});
