/**
 * Phase 9 — `aethirax.identity.v1` over gRPC (§13.3): default-deny scope
 * enforcement for every method, GetUserByEmail hides unverified users,
 * Introspect semantics, RevokeUserGrants limited to the caller's own client
 * with idempotency keys, and per-caller metering of the legacy service.
 *
 * The server here trusts a test-only identity header in place of client
 * certificates (`trustIdentityMetadataForTests`, unreachable from config).
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import * as grpc from '@grpc/grpc-js';
import { startHarness, uniqueEmail, STRONG_PASSWORD, type Harness } from '../regression/harness.js';
import { createGrpcServer, shutdownGrpcServer, type GrpcServerConfig } from '../../src/adapters/inbound/grpc/grpc-server.js';
import { createGrpcHandlers } from '../../src/adapters/inbound/grpc/grpc-handlers.js';
import { addIdentityV1Services, loadIdentityV1, V1_METHODS } from '../../src/adapters/inbound/grpc/identity-v1.js';
import { getLegacyUsage } from '../../src/infrastructure/observability/legacy-usage.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import type { OAuthClient } from '../../src/contexts/oidc/domain/client.js';

let h: Harness;
let server: grpc.Server;
let directory: grpc.Client & Record<string, (req: unknown, md: grpc.Metadata, opts: grpc.CallOptions, cb: (e: grpc.ServiceError | null, r: unknown) => void) => void>;
let tokens: typeof directory;
let appA: OAuthClient;
let appB: OAuthClient;

const ALL_V1 = Object.values(V1_METHODS);

beforeAll(async () => {
  h = await startHarness();
  appA = (await h.container.oidc.registration.register({ name: 'gRPC A', type: 'confidential_web', redirectUris: ['https://grpc-a.example.test/cb'] })).client;
  appB = (await h.container.oidc.registration.register({ name: 'gRPC B', type: 'confidential_web', redirectUris: ['https://grpc-b.example.test/cb'] })).client;

  const config: GrpcServerConfig & { callerClients: Record<string, string>; maxDeadlineMs: number } = {
    serviceSecret: h.env.SERVICE_SECRET,
    allowedCallerIdentities: ['svc-full', 'svc-readonly', 'svc-b'],
    methodScopes: {
      'svc-full': [...ALL_V1, 'ValidateSessionCookie'],
      'svc-readonly': [V1_METHODS.getUser, V1_METHODS.batchGetUsers],
      'svc-b': [V1_METHODS.introspect, V1_METHODS.revokeUserGrants],
    },
    callerClients: { 'svc-full': appA.clientId, 'svc-b': appB.clientId },
    maxDeadlineMs: 5000,
    trustIdentityMetadataForTests: true,
  };
  const created = await createGrpcServer(0, config, createGrpcHandlers(h.container), (s) => addIdentityV1Services(s, config, {
    users: h.container.userRepo,
    tokens: h.container.oidc.queries,
    clients: h.container.oidc.clients,
    revocation: h.container.oidc.revocation,
    idempotency: h.container.idempotencyStore,
    audit: h.container.auditRepo,
  }));
  server = created.server;
  const { UserDirectory, TokenService } = loadIdentityV1();
  directory = new UserDirectory(`127.0.0.1:${created.port}`, grpc.credentials.createInsecure()) as never;
  tokens = new TokenService(`127.0.0.1:${created.port}`, grpc.credentials.createInsecure()) as never;
});

afterAll(async () => {
  directory.close();
  tokens.close();
  await shutdownGrpcServer(server, 2000);
  await h.close();
});

function call<T = Record<string, unknown>>(client: typeof directory, method: string, request: unknown, identity: string | null, extra: Record<string, string> = {}): Promise<T> {
  const md = new grpc.Metadata();
  md.set('x-service-secret', h.env.SERVICE_SECRET);
  if (identity) md.set('x-test-caller-identity', identity);
  for (const [k, v] of Object.entries(extra)) md.set(k, v);
  return new Promise((resolve, reject) => {
    client[method]!(request, md, { deadline: Date.now() + 5000 }, (err, res) => (err ? reject(err) : resolve(res as T)));
  });
}

async function code(p: Promise<unknown>): Promise<{ code: number; appCode: string | undefined }> {
  try {
    await p;
    return { code: grpc.status.OK, appCode: undefined };
  } catch (err) {
    const e = err as grpc.ServiceError;
    return { code: e.code, appCode: e.metadata?.get('aethirax-error-code')[0]?.toString() };
  }
}

async function unverifiedUser(): Promise<{ email: string; userId: string }> {
  const email = uniqueEmail('grpc-unverified');
  const jar = await h.newBrowser();
  const res = await h.http('POST', '/api/v1/auth/signup', { jar, body: { email, password: STRONG_PASSWORD, first_name: 'Un', last_name: 'Verified' } });
  return { email, userId: (res.body as { data: { user: { id: string } } }).data.user.id };
}

// ---------------------------------------------------------------------------
describe('scope enforcement (§13.2)', () => {
  test('every v1 method is default-deny for callers without the scope', async () => {
    const { userId, email } = await h.createVerifiedUser('grpc-scope');
    const cases: [typeof directory, string, unknown][] = [
      [directory, 'GetUser', { sub: userId }],
      [directory, 'BatchGetUsers', { subs: [userId] }],
      [directory, 'GetUserByEmail', { email }],
      [tokens, 'Introspect', { token: 'x' }],
      [tokens, 'RevokeUserGrants', { sub: userId, reason: 'test' }],
    ];
    for (const [client, method, req] of cases) {
      // Not on the allowlist at all, and no identity.
      expect((await code(call(client, method, req, 'svc-unknown'))).code).toBe(grpc.status.PERMISSION_DENIED);
      expect((await code(call(client, method, req, null))).code).toBe(grpc.status.PERMISSION_DENIED);
    }
    // Allowlisted but not scoped for these methods.
    expect((await code(call(directory, 'GetUserByEmail', { email }, 'svc-readonly'))).code).toBe(grpc.status.PERMISSION_DENIED);
    expect((await code(call(tokens, 'Introspect', { token: 'x' }, 'svc-readonly'))).code).toBe(grpc.status.PERMISSION_DENIED);
    expect((await code(call(tokens, 'RevokeUserGrants', { sub: userId }, 'svc-readonly'))).code).toBe(grpc.status.PERMISSION_DENIED);
    // Scoped methods work.
    expect((await code(call(directory, 'GetUser', { sub: userId }, 'svc-readonly'))).code).toBe(grpc.status.OK);
    // A wrong shared secret is refused even with a good identity.
    const md = new grpc.Metadata();
    md.set('x-service-secret', 'wrong'.repeat(8));
    md.set('x-test-caller-identity', 'svc-full');
    const denied = await new Promise<grpc.ServiceError | null>((resolve) => directory['GetUser']!({ sub: userId }, md, {}, (e) => resolve(e)));
    expect(denied?.code).toBe(grpc.status.UNAUTHENTICATED);
  });
});

describe('UserDirectory', () => {
  test('GetUser / BatchGetUsers return public profile fields and status only', async () => {
    const { userId, email } = await h.createVerifiedUser('grpc-dir');
    const { user } = await call<{ user: Record<string, unknown> }>(directory, 'GetUser', { sub: userId }, 'svc-readonly');
    expect(user).toMatchObject({ sub: userId, email, email_verified: true, status: 'USER_STATUS_ACTIVE', given_name: 'Reg', family_name: 'Ression' });
    expect(Object.keys(user).sort()).toEqual(['avatar_url', 'created_at', 'email', 'email_verified', 'family_name', 'given_name', 'name', 'status', 'sub']);
    const missing = crypto.randomUUID();
    const batch = await call<{ users: { sub: string }[]; not_found: string[] }>(directory, 'BatchGetUsers', { subs: [userId, missing] }, 'svc-readonly');
    expect(batch.users.map((u) => u.sub)).toEqual([userId]);
    expect(batch.not_found).toEqual([missing]);
    const tooMany = Array.from({ length: 101 }, () => crypto.randomUUID());
    expect(await code(call(directory, 'BatchGetUsers', { subs: tooMany }, 'svc-readonly'))).toEqual({ code: grpc.status.INVALID_ARGUMENT, appCode: 'TOO_MANY_IDS' });
    expect(await code(call(directory, 'GetUser', { sub: missing }, 'svc-readonly'))).toEqual({ code: grpc.status.NOT_FOUND, appCode: 'USER_NOT_FOUND' });
  });

  test('GetUserByEmail hides unverified users (indistinguishable from unknown) and is audited', async () => {
    const verified = await h.createVerifiedUser('grpc-email');
    const unverified = await unverifiedUser();
    const found = await call<{ user: { sub: string } }>(directory, 'GetUserByEmail', { email: verified.email.toUpperCase() }, 'svc-full');
    expect(found.user.sub).toBe(verified.userId);
    const hidden = await code(call(directory, 'GetUserByEmail', { email: unverified.email }, 'svc-full'));
    const unknown = await code(call(directory, 'GetUserByEmail', { email: uniqueEmail('nobody') }, 'svc-full'));
    expect(hidden).toEqual({ code: grpc.status.NOT_FOUND, appCode: 'USER_NOT_FOUND' });
    expect(unknown).toEqual(hidden);
    await Bun.sleep(50);
    const audits = await getPrismaClient().auditLog.findMany({ where: { event_type: 'grpc_user_lookup_by_email', service_caller_identity: 'svc-full' } });
    expect(audits.length).toBeGreaterThanOrEqual(3);
    expect(JSON.stringify(audits.map((a) => a.metadata))).not.toContain(unverified.email);
  });
});

describe('TokenService', () => {
  async function grantFor(userId: string, client: OAuthClient) {
    const [session] = await h.container.sessionService.list(userId);
    return h.container.oidc.grants.create({
      userId, clientInternalId: client.id, ssoSessionHandle: session!.handle,
      scopes: ['openid'], resources: [], acr: 'urn:aethirax:acr:aal1', amr: ['pwd'], authTime: new Date(),
    });
  }

  test('Introspect: callers must be mapped to a client; foreign tokens are inactive', async () => {
    expect(await code(call(tokens, 'Introspect', { token: 'x' }, 'svc-readonly'))).toMatchObject({ code: grpc.status.PERMISSION_DENIED });
    const inactive = await call<{ active: boolean }>(tokens, 'Introspect', { token: 'not-a-token' }, 'svc-full');
    expect(inactive.active).toBe(false);

    // A real access token issued to appA.
    const { userId } = await h.createVerifiedUser('grpc-introspect');
    const grant = await grantFor(userId, appA);
    const { token } = await h.container.oidc.tokenIssuer.accessToken(appA, { userId, email: 'x', emailVerified: true, name: 'x', givenName: 'x', familyName: '' }, { grantId: grant.id, sid: grant.ssoSessionHandle, acr: 'urn:aethirax:acr:aal1', amr: ['pwd'], authTime: new Date(), scopes: ['openid'] }, null, new Date());
    const own = await call<Record<string, unknown>>(tokens, 'Introspect', { token }, 'svc-full');
    expect(own).toMatchObject({ active: true, sub: userId, client_id: appA.clientId, token_type: 'Bearer' });
    const foreign = await call<{ active: boolean }>(tokens, 'Introspect', { token }, 'svc-b');
    expect(foreign.active).toBe(false);
  });

  test('RevokeUserGrants revokes only the caller\'s own client, requires and honours idempotency keys', async () => {
    const { userId } = await h.createVerifiedUser('grpc-revoke');
    await grantFor(userId, appA);
    await grantFor(userId, appB);

    expect(await code(call(tokens, 'RevokeUserGrants', { sub: userId, reason: 'x' }, 'svc-b'))).toEqual({ code: grpc.status.INVALID_ARGUMENT, appCode: 'IDEMPOTENCY_KEY_REQUIRED' });
    const key = { 'idempotency-key': `revoke-${crypto.randomUUID()}` };
    const first = await call<{ revoked_grants: number }>(tokens, 'RevokeUserGrants', { sub: userId, reason: 'fraud_suspected' }, 'svc-b', key);
    expect(first.revoked_grants).toBe(1);
    // Same key, same request: the original result, nothing revoked again.
    expect(await call<{ revoked_grants: number }>(tokens, 'RevokeUserGrants', { sub: userId, reason: 'fraud_suspected' }, 'svc-b', key)).toEqual(first);
    // Same key, different request: conflict.
    expect(await code(call(tokens, 'RevokeUserGrants', { sub: userId, reason: 'other' }, 'svc-b', key))).toEqual({ code: grpc.status.ALREADY_EXISTS, appCode: 'IDEMPOTENCY_KEY_REUSED' });

    const grants = await getPrismaClient().oAuthGrant.findMany({ where: { user_id: userId }, include: { client: true } });
    expect(grants.find((g) => g.client.client_id === appB.clientId)!.revoked_at).not.toBeNull();
    expect(grants.find((g) => g.client.client_id === appA.clientId)!.revoked_at).toBeNull();
  });
});

describe('legacy service (§13.1)', () => {
  test('legacy methods keep working and are metered per caller', async () => {
    const { jar } = await h.createVerifiedUser('grpc-legacy');
    const cookie = jar.header().split('; ').map((c) => c.split('=')).find(([name]) => name === h.env.COOKIE_NAME)?.[1];
    expect(cookie).toBeDefined();
    const before = getLegacyUsage().filter((u) => u.surface === 'grpc' && u.name === 'ValidateSessionCookie' && u.caller === 'svc-full').reduce((n, u) => n + u.count, 0);
    // Call the legacy method through this server as `svc-full`.
    const protoLoader = await import('@grpc/proto-loader');
    const { LEGACY_AUTH_PROTO, PROTO_ROOT } = await import('@aethirax/proto');
    const definition = protoLoader.loadSync(LEGACY_AUTH_PROTO, { keepCase: true, defaults: true, includeDirs: [PROTO_ROOT] });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const pkg = grpc.loadPackageDefinition(definition) as any;
    const address = (directory as unknown as { getChannel: () => { getTarget: () => string } }).getChannel().getTarget().replace(/^dns:/, '');
    const auth = new pkg.auth.AuthService(address, grpc.credentials.createInsecure());
    const res = await call<{ valid: boolean }>(auth, 'ValidateSessionCookie', { signed_cookie_value: cookie, ip_address: '127.0.0.1', user_agent: 'x' }, 'svc-full');
    auth.close();
    expect(res.valid).toBe(true);
    const after = getLegacyUsage().filter((u) => u.surface === 'grpc' && u.name === 'ValidateSessionCookie' && u.caller === 'svc-full').reduce((n, u) => n + u.count, 0);
    expect(after).toBe(before + 1);
  });
});
