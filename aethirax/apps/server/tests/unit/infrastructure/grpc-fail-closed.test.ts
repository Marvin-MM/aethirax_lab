/**
 * Priority 1: gRPC ValidateSession must fail closed when the session store
 * is unavailable — no JWT fallback, no INTERNAL grpc error masking the
 * specific reason. Downstream services (financial-core) need the
 * SESSION_STORE_UNAVAILABLE error_code to map to a 503, not treat it as an
 * ordinary invalid-session response.
 */
import { describe, test, expect } from 'bun:test';
import { createGrpcHandlers } from '../../../src/adapters/inbound/grpc/grpc-handlers.js';
import { ValidateSessionUseCase, HealthCheckUseCase } from '../../../src/application/use-cases/profile.use-cases.js';
import { AuthSessionStoreUnavailableError } from '../../../src/shared/errors/index.js';
import { createMockSessionStore, createMockUserRepo } from '../../helpers/mocks.js';
import type { Container } from '../../../src/infrastructure/container.js';

function buildContainerStub(sessionStore: ReturnType<typeof createMockSessionStore>): Container {
  const userRepo = createMockUserRepo();
  const validateSessionUseCase = new ValidateSessionUseCase(sessionStore, userRepo);
  const healthCheckUseCase = new HealthCheckUseCase(
    async () => false, // redis down
    async () => true,
    () => ({ redis: 'OPEN' }),
    () => true,
  );

  return {
    sessionStore,
    validateSessionUseCase,
    healthCheckUseCase,
  } as unknown as Container;
}

describe('gRPC handlers (Priority 1: fail closed)', () => {
  test('validateSession returns SESSION_STORE_UNAVAILABLE instead of throwing or falling back', async () => {
    const sessionStore = createMockSessionStore({
      findById: async () => {
        throw new AuthSessionStoreUnavailableError();
      },
    });
    const container = buildContainerStub(sessionStore);
    const handlers = createGrpcHandlers(container);

    const result = await handlers.validateSession('some-id', '1.2.3.4', 'ua');

    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe('SESSION_STORE_UNAVAILABLE');
  });

  test('invalidateSession returns SESSION_STORE_UNAVAILABLE rather than INTERNAL_ERROR when Redis is down', async () => {
    const sessionStore = createMockSessionStore({
      findById: async () => {
        throw new AuthSessionStoreUnavailableError();
      },
    });
    const container = buildContainerStub(sessionStore);
    const handlers = createGrpcHandlers(container);

    const result = await handlers.invalidateSession('some-id');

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
