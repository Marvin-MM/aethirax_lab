/**
 * gRPC server implementation (Priority 14: v2 contract — ValidateSessionCookie
 * — implemented; v1 ValidateSession kept during the transition window).
 *
 * Authorization layering:
 *  1. mTLS caller-identity allowlist (primary, when certs are configured —
 *     interim CN/SAN allowlist with manually-issued certs; no real PKI yet).
 *  2. Shared service secret (defense-in-depth, rotatable through
 *     SERVICE_SECRET_KEY_RING or the legacy current/previous pair).
 *  3. Per-method scopes, keyed by the verified caller identity — only
 *     enforced when mTLS is active, since that's the only point with a
 *     verified (not self-asserted) identity to key it by.
 * Every call has a deadline (the client sets it; grpc-js auto-cancels —
 * handlers check call.cancelled before doing any work or replying) and a
 * request size limit (grpc.max_receive_message_length).
 */
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import * as protobufjs from 'protobufjs';
import fs from 'fs';
import { timingSafeEqual } from 'node:crypto';
import { LEGACY_AUTH_PROTO, PROTO_ROOT } from '@aethirax/proto';
import { logger } from '../../../infrastructure/logger.js';
import { GRPC_SERVICE_SECRET_HEADER, GRPC_MAX_RECEIVE_MESSAGE_LENGTH, GRPC_BATCH_GET_USERS_MAX } from '../../../shared/constants.js';
import { activeVerificationKeys, type KeyLike } from '../../../shared/crypto/key-ring.js';
import { recordLegacyUsage } from '../../../infrastructure/observability/legacy-usage.js';
import { traceGrpcImplementation } from './grpc-tracing.js';

// Fix for Bun/Webpack bundlers breaking protobufjs's dynamic fs require
protobufjs.util.fs = fs as unknown as { [k: string]: unknown };


function loadProto() {
  const packageDefinition = protoLoader.loadSync(LEGACY_AUTH_PROTO, {
    includeDirs: [PROTO_ROOT],
    keepCase: true,
    longs: String,
    enums: String,
    defaults: true,
    oneofs: true,
  });
  return grpc.loadPackageDefinition(packageDefinition);
}

// ---------------------------------------------------------------------------
// Handler interfaces
// ---------------------------------------------------------------------------

export interface GrpcHandlers {
  validateSession: (
    sessionId: string,
    ipAddress: string,
    userAgent: string,
  ) => Promise<{
    valid: boolean;
    userId: string;
    email: string;
    emailVerified: boolean;
    errorCode: string;
  }>;
  validateSessionCookie: (
    signedCookieValue: string,
    ipAddress: string,
    userAgent: string,
  ) => Promise<{
    valid: boolean;
    userId: string;
    email: string;
    emailVerified: boolean;
    role: string;
    permissions: string[];
    aal: number;
    mfaSatisfied: boolean;
    authTime: string;
    sessionCreatedAt: string;
    sessionExpiresAt: string;
    lastStepUpAt: string;
    errorCode: string;
  }>;
  getUserById: (userId: string) => Promise<{
    found: boolean;
    user?: {
      userId: string;
      email: string;
      firstName: string;
      lastName: string;
      username: string;
      phoneNumber: string;
      phoneVerified: boolean;
      emailVerified: boolean;
      avatarUrl: string;
      isActive: boolean;
      createdAt: string;
      lastLoginAt: string;
    };
  }>;
  getUserByEmail: (email: string) => ReturnType<GrpcHandlers['getUserById']>;
  batchGetUsers: (userIds: string[]) => Promise<{
    users: Array<{
      userId: string;
      email: string;
      firstName: string;
      lastName: string;
      username: string;
      phoneNumber: string;
      phoneVerified: boolean;
      emailVerified: boolean;
      avatarUrl: string;
      isActive: boolean;
      createdAt: string;
      lastLoginAt: string;
    }>;
  }>;
  invalidateSession: (sessionId: string, callerIdentity: string | null) => Promise<{ success: boolean; errorCode: string }>;
  invalidateAllUserSessions: (userId: string, callerIdentity: string | null) => Promise<{ success: boolean; revokedCount: number }>;
  healthCheck: () => Promise<{
    healthy: boolean;
    redisOk: boolean;
    dbOk: boolean;
    degradedMode: boolean;
    circuitBreakerStates: Record<string, string>;
  }>;
}

export interface GrpcServerConfig {
  serviceSecret: KeyLike;
  serviceSecretPrevious?: string;
  tlsCertPath?: string;
  tlsKeyPath?: string;
  tlsCaPath?: string;
  /** Cert CNs/SANs allowed to call this service at all. Empty = no mTLS-based restriction (shared secret is the only gate). */
  allowedCallerIdentities: string[];
  /**
   * Caller identity -> RPC method names it may call. DEFAULT-DENY: when mTLS
   * is active, an allowlisted identity with no entry here (or without the
   * method in its list) is refused. Configured via GRPC_METHOD_SCOPES_JSON.
   */
  methodScopes?: Record<string, string[]>;
  /** aethirax.identity.v1: verified caller identity → the OAuth client_id it acts as (TokenService). */
  callerClients?: Record<string, string>;
  /** Server-enforced maximum deadline for v1 methods. */
  maxDeadlineMs?: number;
  /**
   * TEST ONLY — never set from configuration. Takes the caller identity from
   * `x-test-caller-identity` metadata instead of a client certificate, so the
   * suites can exercise scope enforcement without issuing certificates.
   */
  trustIdentityMetadataForTests?: boolean;
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

export function validateSecret(call: grpc.ServerUnaryCall<unknown, unknown>, config: GrpcServerConfig): boolean {
  const values = call.metadata.get(GRPC_SERVICE_SECRET_HEADER);
  const provided = values[0];
  if (typeof provided !== 'string') return false;
  const keyLike = config.serviceSecretPrevious && typeof config.serviceSecret === 'string'
    ? {
        currentKid: 'v1',
        keys: {
          v1: { secret: config.serviceSecret, notAfter: null },
          previous: { secret: config.serviceSecretPrevious, notAfter: null },
        },
      }
    : config.serviceSecret;
  return activeVerificationKeys(keyLike).some((key) => constantTimeEqual(provided, key.secret));
}

interface PeerCertificateLike {
  subject?: { CN?: string };
  subjectaltname?: string;
}

/**
 * Every identity asserted by the verified peer certificate: the subject CN
 * plus DNS and URI subject-alternative names (e.g. SPIFFE IDs). Empty when
 * mTLS isn't active or no certificate was presented.
 */
export function getCallerIdentities(call: grpc.ServerUnaryCall<unknown, unknown>): string[] {
  const peerCert = (call as unknown as { getPeerCertificate?: () => PeerCertificateLike | undefined }).getPeerCertificate?.();
  if (!peerCert) return [];
  const identities: string[] = [];
  if (peerCert.subject?.CN) identities.push(peerCert.subject.CN);
  for (const entry of (peerCert.subjectaltname ?? '').split(',')) {
    const match = /^\s*(DNS|URI):(.+?)\s*$/.exec(entry);
    if (match?.[2]) identities.push(match[2]);
  }
  return identities;
}

/** Identities for authorization: certificate identities (or the test seam). */
function callerIdentitiesFor(call: grpc.ServerUnaryCall<unknown, unknown>, config: GrpcServerConfig): string[] {
  if (config.trustIdentityMetadataForTests) {
    const value = call.metadata.get('x-test-caller-identity')[0];
    return typeof value === 'string' && value ? [value] : [];
  }
  return getCallerIdentities(call);
}

/** The verified identity a call was authorized as (the allowlisted one when mTLS is on). */
export function resolveCallerIdentity(call: grpc.ServerUnaryCall<unknown, unknown>, config: GrpcServerConfig): string | null {
  const identities = callerIdentitiesFor(call, config);
  if (config.allowedCallerIdentities.length > 0) return identities.find((id) => config.allowedCallerIdentities.includes(id)) ?? null;
  return identities[0] ?? null;
}

/** First certificate identity (CN, then SANs), or null. Kept for callers that log a single identity. */
export function getCallerIdentity(call: grpc.ServerUnaryCall<unknown, unknown>): string | null {
  return getCallerIdentities(call)[0] ?? null;
}

function unauthorizedCallback(callback: grpc.sendUnaryData<unknown>, message = 'Invalid or missing service secret'): void {
  callback({ code: grpc.status.UNAUTHENTICATED, message });
}

function forbiddenCallback(callback: grpc.sendUnaryData<unknown>, message: string): void {
  callback({ code: grpc.status.PERMISSION_DENIED, message });
}

function constantTimeEqual(a: string, b: string): boolean {
  const aBuf = Buffer.from(a);
  const bBuf = Buffer.from(b);
  if (aBuf.length !== bBuf.length) return false;
  return timingSafeEqual(aBuf, bBuf);
}

/**
 * Authorizes a unary call: secret (rotatable) -> mTLS caller allowlist (if
 * configured) -> per-method scope (if a verified identity exists). Returns
 * false (and has already responded via callback) when the call should not
 * proceed.
 */
export function authorize(
  methodName: string,
  call: grpc.ServerUnaryCall<unknown, unknown>,
  callback: grpc.sendUnaryData<unknown>,
  config: GrpcServerConfig,
): boolean {
  if (call.cancelled) return false; // deadline already exceeded — do no work

  if (!validateSecret(call, config)) {
    unauthorizedCallback(callback);
    return false;
  }

  if (config.allowedCallerIdentities.length > 0) {
    // mTLS is meant to be active — a missing or non-allowlisted identity
    // is rejected even with a valid shared secret.
    const identity = callerIdentitiesFor(call, config).find((id) => config.allowedCallerIdentities.includes(id));
    if (!identity) {
      forbiddenCallback(callback, 'Caller identity is not on the allowlist');
      return false;
    }

    // Default-deny per-method scopes: no entry, or method not listed → refused.
    const scopes = config.methodScopes?.[identity];
    if (!scopes || !scopes.includes(methodName)) {
      forbiddenCallback(callback, `Caller identity '${identity}' is not permitted to call ${methodName}`);
      return false;
    }
  }

  // D12: legacy AuthService methods (bare names) are metered per caller.
  if (!methodName.includes('/')) recordLegacyUsage('grpc', methodName, resolveCallerIdentity(call, config));
  return true;
}

// ---------------------------------------------------------------------------
// Server factory
// ---------------------------------------------------------------------------

function buildCredentials(config: GrpcServerConfig): grpc.ServerCredentials {
  if (config.tlsCertPath && config.tlsKeyPath && config.tlsCaPath) {
    const rootCerts = fs.readFileSync(config.tlsCaPath);
    const keyCertPairs = [
      { private_key: fs.readFileSync(config.tlsKeyPath), cert_chain: fs.readFileSync(config.tlsCertPath) },
    ];
    // checkClientCertificate=true: require and verify a client cert against rootCerts.
    return grpc.ServerCredentials.createSsl(rootCerts, keyCertPairs, true);
  }

  logger.warn('[gRPC] mTLS not configured — falling back to plaintext + shared-secret-only auth');
  return grpc.ServerCredentials.createInsecure();
}

export async function createGrpcServer(
  port: number,
  config: GrpcServerConfig,
  handlers: GrpcHandlers,
  /** Registers additional services (aethirax.identity.v1) before the server binds. */
  register?: (server: grpc.Server) => void,
): Promise<{ server: grpc.Server; port: number }> {
  const proto = loadProto();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const authPackage = (proto as any)['auth'] as {
    AuthService: { service: grpc.ServiceDefinition };
  };

  const server = new grpc.Server({
    'grpc.max_receive_message_length': GRPC_MAX_RECEIVE_MESSAGE_LENGTH,
    'grpc.max_send_message_length': GRPC_MAX_RECEIVE_MESSAGE_LENGTH,
  });

  server.addService(authPackage.AuthService.service, traceGrpcImplementation('auth.AuthService', {
    // DEPRECATED — kept functioning unchanged during the transition window
    // Remove once every legacy caller has cut over to ValidateSessionCookie.
    ValidateSession: async (
      call: grpc.ServerUnaryCall<{ session_id: string; ip_address: string; user_agent: string }, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('ValidateSession', call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        const r = await handlers.validateSession(call.request.session_id, call.request.ip_address, call.request.user_agent);
        if (call.cancelled) return;
        callback(null, { valid: r.valid, user_id: r.userId, email: r.email, email_verified: r.emailVerified, error_code: r.errorCode });
      } catch (err) {
        logger.error({ err }, '[gRPC] ValidateSession error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },

    ValidateSessionCookie: async (
      call: grpc.ServerUnaryCall<{ signed_cookie_value: string; ip_address: string; user_agent: string }, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('ValidateSessionCookie', call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        const r = await handlers.validateSessionCookie(call.request.signed_cookie_value, call.request.ip_address, call.request.user_agent);
        if (call.cancelled) return;
        callback(null, {
          valid: r.valid,
          user_id: r.userId,
          email: r.email,
          email_verified: r.emailVerified,
          role: r.role,
          permissions: r.permissions,
          aal: r.aal,
          mfa_satisfied: r.mfaSatisfied,
          auth_time: r.authTime,
          session_created_at: r.sessionCreatedAt,
          session_expires_at: r.sessionExpiresAt,
          last_step_up_at: r.lastStepUpAt,
          error_code: r.errorCode,
        });
      } catch (err) {
        logger.error({ err }, '[gRPC] ValidateSessionCookie error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },

    GetUserById: async (
      call: grpc.ServerUnaryCall<{ user_id: string }, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('GetUserById', call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        const r = await handlers.getUserById(call.request.user_id);
        if (call.cancelled) return;
        callback(null, { found: r.found, user: r.user ? { user_id: r.user.userId, email: r.user.email, first_name: r.user.firstName, last_name: r.user.lastName, username: r.user.username, phone_number: r.user.phoneNumber, phone_verified: r.user.phoneVerified, email_verified: r.user.emailVerified, avatar_url: r.user.avatarUrl, is_active: r.user.isActive, created_at: r.user.createdAt, last_login_at: r.user.lastLoginAt } : null });
      } catch (err) {
        logger.error({ err }, '[gRPC] GetUserById error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },

    GetUserByEmail: async (
      call: grpc.ServerUnaryCall<{ email: string }, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('GetUserByEmail', call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        const r = await handlers.getUserByEmail(call.request.email);
        if (call.cancelled) return;
        callback(null, { found: r.found, user: r.user ? { user_id: r.user.userId, email: r.user.email, first_name: r.user.firstName, last_name: r.user.lastName, username: r.user.username, phone_number: r.user.phoneNumber, phone_verified: r.user.phoneVerified, email_verified: r.user.emailVerified, avatar_url: r.user.avatarUrl, is_active: r.user.isActive, created_at: r.user.createdAt, last_login_at: r.user.lastLoginAt } : null });
      } catch (err) {
        logger.error({ err }, '[gRPC] GetUserByEmail error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },

    BatchGetUsers: async (
      call: grpc.ServerUnaryCall<{ user_ids: string[] }, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('BatchGetUsers', call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        if (call.request.user_ids.length > GRPC_BATCH_GET_USERS_MAX) {
          callback({ code: grpc.status.INVALID_ARGUMENT, message: `At most ${GRPC_BATCH_GET_USERS_MAX} user_ids per call` });
          return;
        }
        const r = await handlers.batchGetUsers(call.request.user_ids);
        if (call.cancelled) return;
        // proto-loader keepCase:true — must emit snake_case keys (like GetUserById),
        // otherwise the camelCase handler objects don't map to the proto fields and
        // every user is serialized empty (downstream shows "Unknown user").
        callback(null, {
          users: r.users.map((u) => ({
            user_id: u.userId,
            email: u.email,
            first_name: u.firstName,
            last_name: u.lastName,
            username: u.username,
            phone_number: u.phoneNumber,
            phone_verified: u.phoneVerified,
            email_verified: u.emailVerified,
            avatar_url: u.avatarUrl,
            is_active: u.isActive,
            created_at: u.createdAt,
            last_login_at: u.lastLoginAt,
          })),
        });
      } catch (err) {
        logger.error({ err }, '[gRPC] BatchGetUsers error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },

    InvalidateSession: async (
      call: grpc.ServerUnaryCall<{ session_id: string }, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('InvalidateSession', call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        const r = await handlers.invalidateSession(call.request.session_id, getCallerIdentity(call as grpc.ServerUnaryCall<unknown, unknown>));
        if (call.cancelled) return;
        callback(null, { success: r.success, error_code: r.errorCode });
      } catch (err) {
        logger.error({ err }, '[gRPC] InvalidateSession error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },

    InvalidateAllUserSessions: async (
      call: grpc.ServerUnaryCall<{ user_id: string }, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('InvalidateAllUserSessions', call as grpc.ServerUnaryCall<unknown, unknown>, callback, config)) return;
      try {
        const r = await handlers.invalidateAllUserSessions(call.request.user_id, getCallerIdentity(call as grpc.ServerUnaryCall<unknown, unknown>));
        if (call.cancelled) return;
        callback(null, { success: r.success, revoked_count: r.revokedCount });
      } catch (err) {
        logger.error({ err }, '[gRPC] InvalidateAllUserSessions error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },

    HealthCheck: async (
      call: grpc.ServerUnaryCall<unknown, unknown>,
      callback: grpc.sendUnaryData<unknown>,
    ) => {
      if (!authorize('HealthCheck', call, callback, config)) return;
      try {
        const r = await handlers.healthCheck();
        if (call.cancelled) return;
        callback(null, { healthy: r.healthy, redis_ok: r.redisOk, db_ok: r.dbOk, degraded_mode: r.degradedMode, circuit_breaker_states: r.circuitBreakerStates });
      } catch (err) {
        logger.error({ err }, '[gRPC] HealthCheck error');
        callback({ code: grpc.status.INTERNAL, message: 'Internal error' });
      }
    },
  } as never));

  register?.(server);
  const credentials = buildCredentials(config);

  return new Promise<{ server: grpc.Server; port: number }>((resolve, reject) => {
    server.bindAsync(`0.0.0.0:${port}`, credentials, (error, boundPort) => {
      if (error) {
        logger.fatal({ error }, '[gRPC] Failed to bind server');
        reject(error);
        return;
      }
      logger.info({ port: boundPort, mtls: !!(config.tlsCertPath && config.tlsKeyPath) }, '[gRPC] Server bound and listening');
      resolve({ server, port: boundPort });
    });
  });
}

/** Stops accepting new calls and waits (bounded) for in-flight calls to finish. */
export function shutdownGrpcServer(server: grpc.Server, timeoutMs = 10_000): Promise<void> {
  return new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      server.forceShutdown();
      resolve();
    }, timeoutMs);
    server.tryShutdown(() => {
      clearTimeout(timer);
      resolve();
    });
  });
}
