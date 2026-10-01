/**
 * `aethirax.identity.v1` gRPC services (§13.2): UserDirectory and
 * TokenService, served on the same server as the legacy AuthService.
 *
 * Every method goes through the same gate as the legacy methods — shared
 * secret, mTLS caller allowlist, DEFAULT-DENY per-method scopes keyed by the
 * verified identity (fully-qualified method names, e.g.
 * `aethirax.identity.v1.UserDirectory/GetUserByEmail`) — plus:
 *   - a server-enforced maximum deadline;
 *   - request size limits (server-wide max message size, 100 subs per batch);
 *   - `idempotency-key` metadata on mutating calls;
 *   - structured errors: gRPC status + `aethirax-error-code` trailer.
 * No credential verification methods exist over gRPC.
 */
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import { createHash } from 'node:crypto';
import { PROTO_ROOT, TOKEN_SERVICE_V1_PROTO, USER_DIRECTORY_V1_PROTO } from '@aethirax/proto';
import type { IAuditLogRepository, IUserRepository } from '../../../ports/outbound/index.js';
import type { User } from '../../../domain/entities/index.js';
import type { TokenQueryService } from '../../../contexts/oidc/application/token-query.service.js';
import type { IClientRepository } from '../../../contexts/oidc/ports/oidc.ports.js';
import type { GrantRevocationService } from '../../../contexts/oidc/application/grant-revocation.service.js';
import type { OAuthClient } from '../../../contexts/oidc/domain/client.js';
import { IDEMPOTENCY_KEY_PATTERN, type IIdempotencyStore } from '../../../contexts/platform/ports/idempotency.port.js';
import { GRPC_BATCH_GET_USERS_MAX } from '../../../shared/constants.js';
import { AuditEventType } from '../../../shared/types/index.js';
import { logger } from '../../../infrastructure/logger.js';
import { authorize, resolveCallerIdentity, type GrpcServerConfig } from './grpc-server.js';
import { traceGrpcImplementation } from './grpc-tracing.js';

export const V1_PACKAGE = 'aethirax.identity.v1';
export const V1_METHODS = {
  getUser: `${V1_PACKAGE}.UserDirectory/GetUser`,
  batchGetUsers: `${V1_PACKAGE}.UserDirectory/BatchGetUsers`,
  getUserByEmail: `${V1_PACKAGE}.UserDirectory/GetUserByEmail`,
  introspect: `${V1_PACKAGE}.TokenService/Introspect`,
  revokeUserGrants: `${V1_PACKAGE}.TokenService/RevokeUserGrants`,
} as const;

const DEFAULT_MAX_DEADLINE_MS = 10_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface IdentityV1Deps {
  users: IUserRepository;
  tokens: TokenQueryService;
  clients: IClientRepository;
  revocation: GrantRevocationService;
  idempotency: IIdempotencyStore;
  audit: IAuditLogRepository;
}

class V1Error extends Error {
  constructor(readonly code: grpc.status, readonly appCode: string, message: string) {
    super(message);
  }
}

function toGrpcError(err: unknown): Partial<grpc.StatusObject> {
  const metadata = new grpc.Metadata();
  if (err instanceof V1Error) {
    metadata.set('aethirax-error-code', err.appCode);
    return { code: err.code, details: err.message, metadata };
  }
  logger.error({ err }, '[gRPC v1] unexpected error');
  metadata.set('aethirax-error-code', 'INTERNAL_ERROR');
  return { code: grpc.status.INTERNAL, details: 'Internal error', metadata };
}

function withDeadline<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => {
      timer = setTimeout(() => reject(new V1Error(grpc.status.DEADLINE_EXCEEDED, 'DEADLINE_EXCEEDED', 'Server deadline exceeded')), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

function toV1User(user: User): Record<string, unknown> {
  return {
    sub: user.id,
    email: user.email,
    email_verified: user.emailVerified,
    name: `${user.firstName} ${user.lastName}`.trim(),
    given_name: user.firstName,
    family_name: user.lastName,
    avatar_url: user.avatarUrl ?? '',
    status: !user.isActive ? 'USER_STATUS_DEACTIVATED' : user.status === 'deletion_scheduled' ? 'USER_STATUS_DELETION_SCHEDULED' : 'USER_STATUS_ACTIVE',
    created_at: user.createdAt.toISOString(),
  };
}

export function loadIdentityV1(): { UserDirectory: grpc.ServiceClientConstructor; TokenService: grpc.ServiceClientConstructor } {
  const definition = protoLoader.loadSync([USER_DIRECTORY_V1_PROTO, TOKEN_SERVICE_V1_PROTO], {
    includeDirs: [PROTO_ROOT], keepCase: true, longs: Number, enums: String, defaults: true, oneofs: true,
  });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const pkg = (grpc.loadPackageDefinition(definition) as any).aethirax.identity.v1;
  return { UserDirectory: pkg.UserDirectory, TokenService: pkg.TokenService };
}

export function addIdentityV1Services(server: grpc.Server, config: GrpcServerConfig & { callerClients?: Record<string, string>; maxDeadlineMs?: number }, deps: IdentityV1Deps): void {
  const services = loadIdentityV1();
  const maxDeadline = config.maxDeadlineMs ?? DEFAULT_MAX_DEADLINE_MS;

  type Ctx = { identity: string | null; metadata: grpc.Metadata };
  function unary<Req>(method: string, run: (req: Req, ctx: Ctx) => Promise<unknown>) {
    return async (call: grpc.ServerUnaryCall<Req, unknown>, callback: grpc.sendUnaryData<unknown>) => {
      if (!authorize(method, call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        const identity = resolveCallerIdentity(call as grpc.ServerUnaryCall<unknown, unknown>, config);
        const result = await withDeadline(run(call.request, { identity, metadata: call.metadata }), maxDeadline);
        if (call.cancelled) return;
        callback(null, result);
      } catch (err) {
        if (!call.cancelled) callback(toGrpcError(err));
      }
    };
  }

  async function callerClient(identity: string | null): Promise<OAuthClient> {
    const clientId = identity ? config.callerClients?.[identity] : undefined;
    const client = clientId ? await deps.clients.findByClientId(clientId) : null;
    if (!client || client.status !== 'active') {
      throw new V1Error(grpc.status.PERMISSION_DENIED, 'CALLER_NOT_MAPPED_TO_CLIENT', 'The caller identity is not mapped to an active OAuth client');
    }
    return client;
  }

  function requireSub(sub: string): string {
    if (!UUID.test(sub ?? '')) throw new V1Error(grpc.status.INVALID_ARGUMENT, 'INVALID_ARGUMENT', 'sub must be a user identifier');
    return sub.toLowerCase();
  }

  server.addService(services.UserDirectory.service, traceGrpcImplementation(`${V1_PACKAGE}.UserDirectory`, {
    GetUser: unary<{ sub: string }>(V1_METHODS.getUser, async (req) => {
      const user = await deps.users.findById(requireSub(req.sub));
      if (!user) throw new V1Error(grpc.status.NOT_FOUND, 'USER_NOT_FOUND', 'User not found');
      return { user: toV1User(user) };
    }),

    BatchGetUsers: unary<{ subs: string[] }>(V1_METHODS.batchGetUsers, async (req) => {
      const subs = [...new Set(req.subs ?? [])];
      if (subs.length > GRPC_BATCH_GET_USERS_MAX) {
        throw new V1Error(grpc.status.INVALID_ARGUMENT, 'TOO_MANY_IDS', `At most ${GRPC_BATCH_GET_USERS_MAX} subs per call`);
      }
      const valid = subs.filter((s) => UUID.test(s)).map((s) => s.toLowerCase());
      const users = valid.length ? await deps.users.findMany(valid) : [];
      const found = new Set(users.map((u) => u.id));
      return { users: users.map(toV1User), not_found: subs.filter((s) => !found.has(s.toLowerCase())) };
    }),

    GetUserByEmail: unary<{ email: string }>(V1_METHODS.getUserByEmail, async (req, ctx) => {
      const email = (req.email ?? '').trim().toLowerCase();
      if (!email || email.length > 320) throw new V1Error(grpc.status.INVALID_ARGUMENT, 'INVALID_ARGUMENT', 'email is required');
      const user = await deps.users.findByEmail(email);
      const visible = user && user.emailVerified ? user : null;
      void deps.audit.create({
        id: crypto.randomUUID(),
        userId: visible?.id ?? null,
        eventType: AuditEventType.GRPC_USER_LOOKUP_BY_EMAIL,
        ipAddress: 'grpc',
        userAgent: 'grpc',
        actorType: 'service',
        ...(ctx.identity && { serviceCallerIdentity: ctx.identity }),
        metadata: { found: !!visible },
      });
      // Unverified addresses are indistinguishable from unknown ones.
      if (!visible) throw new V1Error(grpc.status.NOT_FOUND, 'USER_NOT_FOUND', 'User not found');
      return { user: toV1User(visible) };
    }),
  } as never));

  server.addService(services.TokenService.service, traceGrpcImplementation(`${V1_PACKAGE}.TokenService`, {
    Introspect: unary<{ token: string; token_type_hint: string }>(V1_METHODS.introspect, async (req, ctx) => {
      const client = await callerClient(ctx.identity);
      if (!req.token) throw new V1Error(grpc.status.INVALID_ARGUMENT, 'INVALID_ARGUMENT', 'token is required');
      const r = await deps.tokens.introspect(client, req.token, req.token_type_hint || null);
      if (!r['active']) return { active: false };
      return {
        active: true,
        token_type: String(r['token_type'] ?? ''),
        sub: String(r['sub'] ?? ''),
        client_id: String(r['client_id'] ?? ''),
        scope: String(r['scope'] ?? ''),
        aud: typeof r['aud'] === 'string' ? r['aud'] : '',
        exp: Number(r['exp'] ?? 0),
        iat: Number(r['iat'] ?? 0),
        jti: String(r['jti'] ?? ''),
        sid: String(r['sid'] ?? ''),
        acr: String(r['acr'] ?? ''),
        amr: Array.isArray(r['amr']) ? r['amr'].map(String) : [],
        auth_time: Number(r['auth_time'] ?? 0),
      };
    }),

    RevokeUserGrants: unary<{ sub: string; reason: string }>(V1_METHODS.revokeUserGrants, async (req, ctx) => {
      const client = await callerClient(ctx.identity);
      const sub = requireSub(req.sub);
      const reason = (req.reason ?? '').slice(0, 64);
      const key = String(ctx.metadata.get('idempotency-key')[0] ?? '');
      if (!IDEMPOTENCY_KEY_PATTERN.test(key)) {
        throw new V1Error(grpc.status.INVALID_ARGUMENT, 'IDEMPOTENCY_KEY_REQUIRED', 'idempotency-key metadata (8-128 chars) is required');
      }
      const scope = `grpc:${V1_METHODS.revokeUserGrants}:${client.clientId}`;
      const requestHash = createHash('sha256').update(JSON.stringify({ sub, reason })).digest('hex');
      const begun = await deps.idempotency.begin(scope, key, requestHash);
      if (begun.state === 'replay') return begun.response;
      if (begun.state === 'conflict') throw new V1Error(grpc.status.ALREADY_EXISTS, 'IDEMPOTENCY_KEY_REUSED', 'idempotency-key was used with a different request');
      if (begun.state === 'in_progress') throw new V1Error(grpc.status.ABORTED, 'IDEMPOTENCY_KEY_IN_PROGRESS', 'A request with this idempotency-key is in progress');
      try {
        const revoked = await deps.revocation.revokeForUser(sub, 'service_revoked', client.id);
        const response = { revoked_grants: revoked.length };
        void deps.audit.create({
          id: crypto.randomUUID(),
          userId: sub,
          eventType: AuditEventType.GRPC_USER_GRANTS_REVOKED,
          ipAddress: 'grpc',
          userAgent: 'grpc',
          actorType: 'service',
          ...(ctx.identity && { serviceCallerIdentity: ctx.identity }),
          severity: 'warning',
          metadata: { clientId: client.clientId, revoked: revoked.length, reason },
        });
        await deps.idempotency.complete(scope, key, requestHash, response);
        return response;
      } catch (err) {
        await deps.idempotency.abandon(scope, key);
        throw err;
      }
    }),
  } as never));
}
