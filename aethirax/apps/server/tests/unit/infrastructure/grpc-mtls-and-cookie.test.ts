/**
 * Priority 14: gRPC v2 — mTLS caller-identity allowlist/scope enforcement
 * (authorize/validateSecret/getCallerIdentity in grpc-server.ts) and the
 * ValidateSessionCookie handler's enriched claims, exercised directly
 * against fake grpc.ServerUnaryCall-shaped objects (no real TLS handshake
 * needed — these are pure functions over call.metadata / call.cancelled /
 * call.getPeerCertificate()).
 */
import { describe, test, expect } from 'bun:test';
import * as grpc from '@grpc/grpc-js';
import {
  validateSecret,
  getCallerIdentity,
  authorize,
  type GrpcServerConfig,
} from '../../../src/adapters/inbound/grpc/grpc-server.js';
import { createGrpcHandlers } from '../../../src/adapters/inbound/grpc/grpc-handlers.js';
import { ValidateSessionCookieUseCase } from '../../../src/application/use-cases/validate-session-cookie.use-case.js';
import { SessionService } from '../../../src/contexts/session/application/session.service.js';
import { DEFAULT_SESSION_CLASS_POLICY } from '../../../src/contexts/session/domain/session-class.js';
import { UaParserDeviceParser } from '../../../src/contexts/session/adapters/device-parser.js';
import { noGeoIp } from '../../../src/contexts/session/adapters/geoip.js';
import type { ISsoSessionStore } from '../../../src/contexts/session/ports/sso-session-store.port.js';
import { createTestSessionService } from '../../helpers/in-memory-session-store.js';
import { signCookie } from '../../../src/shared/crypto/cookie-signer.js';
import { AuthSessionStoreUnavailableError } from '../../../src/shared/errors/index.js';
import type { Container } from '../../../src/infrastructure/container.js';

const COOKIE_SECRET = 'test-cookie-secret-minimum-32-characters-long';

function fakeCall(opts: {
  secret?: string;
  cn?: string | null;
  san?: string;
  cancelled?: boolean;
}): grpc.ServerUnaryCall<unknown, unknown> {
  const metadata = new grpc.Metadata();
  if (opts.secret !== undefined) metadata.set('x-service-secret', opts.secret);

  return {
    metadata,
    cancelled: opts.cancelled ?? false,
    getPeerCertificate: () =>
      opts.cn || opts.san ? { subject: opts.cn ? { CN: opts.cn } : {}, ...(opts.san && { subjectaltname: opts.san }) } : undefined,
  } as unknown as grpc.ServerUnaryCall<unknown, unknown>;
}

const PRODUCT_SCOPES = { 'product-service': ['ValidateSession', 'ValidateSessionCookie', 'HealthCheck'] };

function baseConfig(overrides: Partial<GrpcServerConfig> = {}): GrpcServerConfig {
  return {
    serviceSecret: 'current-secret',
    allowedCallerIdentities: [],
    ...overrides,
  };
}

interface CapturedCallback {
  (...args: unknown[]): void;
  calls: unknown[][];
}

function captureCallback(): CapturedCallback {
  const calls: unknown[][] = [];
  const fn = ((...args: unknown[]) => {
    calls.push(args);
  }) as CapturedCallback;
  fn.calls = calls;
  return fn;
}

function firstCallError(callback: CapturedCallback): { code: grpc.status } {
  return callback.calls[0]?.[0] as { code: grpc.status };
}

describe('gRPC mTLS allowlist + scope enforcement (Priority 14)', () => {
  test('validateSecret accepts current secret', () => {
    const call = fakeCall({ secret: 'current-secret' });
    expect(validateSecret(call, baseConfig())).toBe(true);
  });

  test('validateSecret accepts previous secret during rotation window', () => {
    const call = fakeCall({ secret: 'old-secret' });
    expect(
      validateSecret(call, baseConfig({ serviceSecretPrevious: 'old-secret' })),
    ).toBe(true);
  });

  test('validateSecret accepts any active service-secret key-ring entry', () => {
    const call = fakeCall({ secret: 'old-secret' });
    expect(
      validateSecret(call, baseConfig({
        serviceSecret: {
          currentKid: 'current',
          keys: {
            current: { secret: 'current-secret', notAfter: null },
            old: { secret: 'old-secret', notAfter: new Date(Date.now() + 60_000) },
          },
        },
      })),
    ).toBe(true);
  });

  test('validateSecret rejects unknown secret', () => {
    const call = fakeCall({ secret: 'wrong' });
    expect(validateSecret(call, baseConfig())).toBe(false);
  });

  test('getCallerIdentity reads the peer cert CN when present', () => {
    const call = fakeCall({ cn: 'product-service' });
    expect(getCallerIdentity(call)).toBe('product-service');
  });

  test('getCallerIdentity returns null when no peer cert is presented', () => {
    const call = fakeCall({});
    expect(getCallerIdentity(call)).toBeNull();
  });

  test('authorize rejects a non-allowlisted cert identity even with a valid shared secret', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'current-secret', cn: 'some-other-service' });
    const config = baseConfig({ allowedCallerIdentities: ['product-service'] });

    const ok = authorize('ValidateSessionCookie', call, callback, config);

    expect(ok).toBe(false);
    expect(firstCallError(callback)).toMatchObject({ code: grpc.status.PERMISSION_DENIED });
  });

  test('authorize rejects a missing cert when an allowlist is configured', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'current-secret', cn: null });
    const config = baseConfig({ allowedCallerIdentities: ['product-service'] });

    const ok = authorize('ValidateSessionCookie', call, callback, config);

    expect(ok).toBe(false);
    expect(firstCallError(callback)).toMatchObject({ code: grpc.status.PERMISSION_DENIED });
  });

  test('authorize allows an allowlisted identity calling a method within its scope', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'current-secret', cn: 'product-service' });
    const config = baseConfig({ allowedCallerIdentities: ['product-service'], methodScopes: PRODUCT_SCOPES });

    const ok = authorize('ValidateSessionCookie', call, callback, config);

    expect(ok).toBe(true);
    expect(callback.calls).toHaveLength(0);
  });

  test('authorize rejects an allowlisted identity calling a method outside its scope', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'current-secret', cn: 'product-service' });
    const config = baseConfig({ allowedCallerIdentities: ['product-service'], methodScopes: PRODUCT_SCOPES });

    const ok = authorize('GetUserByEmail', call, callback, config);

    expect(ok).toBe(false);
    expect(firstCallError(callback)).toMatchObject({ code: grpc.status.PERMISSION_DENIED });
  });

  test('authorize is default-deny for an allowlisted identity with no scope entry', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'current-secret', cn: 'product-service' });
    const config = baseConfig({ allowedCallerIdentities: ['product-service'] });

    expect(authorize('HealthCheck', call, callback, config)).toBe(false);
    expect(firstCallError(callback)).toMatchObject({ code: grpc.status.PERMISSION_DENIED });
  });

  test('authorize matches an allowlisted identity carried in a URI SAN (e.g. SPIFFE)', () => {
    const callback = captureCallback();
    const spiffe = 'spiffe://aethirax.internal/ns/prod/sa/billing';
    const call = fakeCall({ secret: 'current-secret', cn: 'unrelated-cn', san: `DNS:billing.internal, URI:${spiffe}` });
    const config = baseConfig({ allowedCallerIdentities: [spiffe], methodScopes: { [spiffe]: ['ValidateSessionCookie'] } });

    expect(authorize('ValidateSessionCookie', call, callback, config)).toBe(true);
    expect(callback.calls).toHaveLength(0);
  });

  test('authorize rejects an invalid shared secret before even checking identity', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'wrong', cn: 'product-service' });
    const config = baseConfig({ allowedCallerIdentities: ['product-service'] });

    const ok = authorize('ValidateSessionCookie', call, callback, config);

    expect(ok).toBe(false);
    expect(firstCallError(callback)).toMatchObject({ code: grpc.status.UNAUTHENTICATED });
  });

  test('authorize does nothing and returns false for an already-cancelled (deadline-exceeded) call', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'current-secret', cancelled: true });
    const config = baseConfig();

    const ok = authorize('ValidateSessionCookie', call, callback, config);

    expect(ok).toBe(false);
    expect(callback.calls).toHaveLength(0);
  });

  test('authorize with no allowlist configured falls back to shared-secret-only auth (today\'s behavior)', () => {
    const callback = captureCallback();
    const call = fakeCall({ secret: 'current-secret', cn: null });
    const config = baseConfig({ allowedCallerIdentities: [] });

    const ok = authorize('GetUserByEmail', call, callback, config);

    expect(ok).toBe(true);
  });
});

describe('gRPC ValidateSessionCookie handler (Priority 14)', () => {
  function buildContainerStub(sessionService: SessionService): Container {
    const validateSessionCookieUseCase = new ValidateSessionCookieUseCase(sessionService, COOKIE_SECRET);
    // Active status + legacy role/permissions come from the cached account state.
    const accountStateService = {
      get: async () => ({ isActive: true, roleName: 'user', permissions: [] as string[] }),
    };
    return { validateSessionCookieUseCase, accountStateService } as unknown as Container;
  }

  const user = { id: 'user-1', email: 'user@example.com', emailVerified: true };

  test('returns enriched claims (aal, mfaSatisfied, authTime, lastStepUpAt) for a valid AAL2 session', async () => {
    const sessions = createTestSessionService();
    const { secret } = await sessions.issue({ user, sessionClass: 'standard', authEvents: [{ method: 'password' }, { method: 'totp' }], ipAddress: '1.2.3.4', userAgent: 'ua' });
    const handlers = createGrpcHandlers(buildContainerStub(sessions));

    const cookieValue = await signCookie(secret, COOKIE_SECRET);
    const result = await handlers.validateSessionCookie(cookieValue, '1.2.3.4', 'ua');

    expect(result.valid).toBe(true);
    expect(result.userId).toBe('user-1');
    expect(result.aal).toBe(2);
    expect(result.mfaSatisfied).toBe(true);
    expect(result.lastStepUpAt).not.toBe('');
    expect(result.authTime).not.toBe('');
    expect(result.sessionCreatedAt).not.toBe('');
    expect(result.sessionExpiresAt).not.toBe('');
  });

  test('accepts the hosted cookie format (raw secret) as well as the legacy signed format', async () => {
    const sessions = createTestSessionService();
    const { secret } = await sessions.issue({ user, sessionClass: 'standard', authEvents: [{ method: 'password' }], ipAddress: '1.2.3.4', userAgent: 'ua' });
    const handlers = createGrpcHandlers(buildContainerStub(sessions));
    const result = await handlers.validateSessionCookie(secret, '1.2.3.4', 'ua');
    expect(result.valid).toBe(true);
    expect(result.aal).toBe(1);
  });

  test('returns SESSION_STORE_UNAVAILABLE rather than throwing when Redis is down', async () => {
    const store = new Proxy({} as ISsoSessionStore, {
      get: () => async () => { throw new AuthSessionStoreUnavailableError(); },
    });
    const sessions = new SessionService(store, DEFAULT_SESSION_CLASS_POLICY, {
      loadDurableVersion: async () => 0, device: new UaParserDeviceParser(), geo: noGeoIp, migrateLegacyRecords: true,
    });
    const handlers = createGrpcHandlers(buildContainerStub(sessions));

    const cookieValue = await signCookie('S'.repeat(43), COOKIE_SECRET);
    const result = await handlers.validateSessionCookie(cookieValue, '1.2.3.4', 'ua');

    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe('SESSION_STORE_UNAVAILABLE');
  });

  test('rejects a session whose version no longer matches the live counter (revoke-all)', async () => {
    const sessions = createTestSessionService();
    const { secret } = await sessions.issue({ user, sessionClass: 'standard', authEvents: [{ method: 'password' }], ipAddress: '1.2.3.4', userAgent: 'ua' });
    await sessions.memory.incrementUserVersion('user-1'); // bumped — revoked
    const handlers = createGrpcHandlers(buildContainerStub(sessions));

    const cookieValue = await signCookie(secret, COOKIE_SECRET);
    const result = await handlers.validateSessionCookie(cookieValue, '1.2.3.4', 'ua');

    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe('SESSION_INVALID');
  });
});
