/**
 * Application entrypoint.
 * Boot sequence:
 *   1. Validate environment variables (crash-fast if invalid)
 *   2. Initialize Redis (with reconnection/circuit breaker)
 *   3. Initialize PostgreSQL (via Prisma)
 *   4. Wire DI container
 *   5. Start HTTP server
 *   6. Start gRPC server
 *   7. Register graceful shutdown handlers
 */
import { validateEnv, getSuperadminEmails, getSuperadminUserIds } from './infrastructure/config/env.js';
import { bootstrapStaffAdmins } from './contexts/identity/application/staff-admin-bootstrap.js';
import { logger } from './infrastructure/logger.js';
import { initRedis, disconnectRedis } from './adapters/outbound/cache/redis-client.js';
import { disconnectPrisma, getPrismaClient } from './adapters/outbound/persistence/prisma-client.js';
import { createContainer } from './infrastructure/container.js';
import { createHttpServer, createInternalServer } from './server.js';
import { OtpCleanupJob } from './infrastructure/jobs/otp-cleanup.job.js';
import { AuditIpMaskJob } from './infrastructure/jobs/audit-ip-mask.job.js';
import { RetentionJob } from './infrastructure/jobs/retention.job.js';
import { EmailOutboxWorker } from './infrastructure/jobs/email-outbox.worker.js';
import { PrismaEmailOutboxRepository } from './adapters/outbound/persistence/prisma-email-outbox.repository.js';
import { ResendApiClient } from './adapters/outbound/notification/resend-api.client.js';
import { resolveKeyRing } from './shared/crypto/key-ring.js';
import { initTracing, withSpan } from './infrastructure/observability/telemetry.js';
import { initMetrics } from './infrastructure/observability/security-metrics.js';

async function bootstrap() {
  // Step 1: Validate environment
  const env = validateEnv();
  logger.info({ nodeEnv: env.NODE_ENV, port: env.PORT, grpcPort: env.GRPC_PORT }, '🚀 Auth Service starting...');

  // §14.7: OpenTelemetry (no-op without OTEL_EXPORTER_OTLP_ENDPOINT).
  const telemetryEndpoint = env.OTEL_EXPORTER_OTLP_ENDPOINT ?? null;
  const shutdownTracing = initTracing({ serviceName: env.OTEL_SERVICE_NAME, serviceVersion: process.env['npm_package_version'] ?? '1.0.0', endpoint: telemetryEndpoint, sampleRatio: env.OTEL_TRACES_SAMPLE_RATIO });

  // Step 2: Initialize Redis
  const redis = initRedis(env.REDIS_URL, env.REDIS_PASSWORD || undefined);

  // Wait for Redis to be ready (max 10 seconds)
  await new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Redis connection timeout (10s)')), 10000);
    redis.once('ready', () => {
      clearTimeout(timeout);
      logger.info('[Bootstrap] Redis ready');
      resolve();
    });
    redis.once('error', (err) => {
      if ((err as NodeJS.ErrnoException).code === 'ECONNREFUSED') {
        // Redis is not running — continue in degraded mode if configured
        if (env.ALLOW_DEGRADED_MODE) {
          logger.warn('[Bootstrap] Redis unavailable — starting in degraded mode');
          clearTimeout(timeout);
          resolve();
        } else {
          clearTimeout(timeout);
          reject(err);
        }
      }
    });
  });

  // Step 3–4: Wire DI container (also initializes Prisma connection)
  const container = await createContainer(env, redis);
  const shutdownMetrics = initMetrics({
    serviceName: env.OTEL_SERVICE_NAME,
    serviceVersion: process.env['npm_package_version'] ?? '1.0.0',
    endpoint: telemetryEndpoint,
    killSwitchStates: async () => (await container.killSwitches.list()).map((k) => ({ key: k.key, engaged: k.enabled })),
  });
  logger.info('[Bootstrap] DI container initialized');

  // Seed default RBAC roles/permissions and promote configured superadmins.
  const { promoted } = await container.rbacService.seedAndReconcile();
  logger.info({ promoted }, '[Bootstrap] Legacy RBAC seeded; superadmins reconciled');
  const staffAdmins = await bootstrapStaffAdmins(container.staffAdminRepo, container.auditRepo, {
    emails: getSuperadminEmails(),
    userIds: getSuperadminUserIds(),
  });
  logger.info({ promoted: staffAdmins }, '[Bootstrap] Staff administrators reconciled');

  // OIDC: an active signing key must exist before the first token is issued
  // (created under an advisory lock, so concurrent replicas agree).
  await container.oidc.signingKeys.ensureActiveKey();
  // Retiring keys become `retired` once every token they signed has expired.
  const keyRetirementTimer = setInterval(() => {
    container.oidc.signingKeys.retireExpired().catch((err: unknown) => logger.error({ err }, '[OIDC] signing key retirement failed'));
  }, 15 * 60 * 1000);
  keyRetirementTimer.unref();

  // Account lifecycle (§10): recovery notices/readiness/expiry, hard deletes,
  // retention purges. Every step is idempotent, so replicas may overlap.
  const lifecycleTimer = setInterval(() => {
    void container.lifecycle.runMaintenance();
    container.idempotencyStore.purgeExpired().catch((err: unknown) => logger.error({ err }, '[Platform] idempotency purge failed'));
  }, 5 * 60 * 1000);
  lifecycleTimer.unref();

  // Webhook + back-channel logout delivery (§12): SKIP LOCKED claims with a
  // lease, so several replicas can poll without double delivery.
  const deliveryTimer = setInterval(() => {
    withSpan('outbox delivery.cycle', { 'outbox.kind': 'webhook' }, () => container.events.worker.runOnce())
      .catch((err: unknown) => logger.error({ err }, '[Events] delivery cycle failed'));
  }, 2000);
  deliveryTimer.unref();

  // Audit hash chain (§14.4): daily verification; a break is a critical alert.
  const auditChainTimer = setInterval(() => {
    container.auditChainVerifier.verify().catch((err: unknown) => logger.error({ err }, '[Audit] chain verification failed to run'));
  }, 24 * 60 * 60 * 1000);
  auditChainTimer.unref();

  // Start background jobs
  const prisma = getPrismaClient();
  const outboxPayloadKeyRing = resolveKeyRing({
    ringJson: env.OUTBOX_PAYLOAD_KEY_RING,
    currentSecret: env.OUTBOX_PAYLOAD_ENCRYPTION_KEY ?? env.ENCRYPTION_KEY,
  });
  const serviceSecretKeyRing = resolveKeyRing({
    ringJson: env.SERVICE_SECRET_KEY_RING,
    currentSecret: env.SERVICE_SECRET,
    previousSecret: env.SERVICE_SECRET_PREVIOUS,
  });
  const otpCleanupJob = new OtpCleanupJob(prisma);
  otpCleanupJob.start();
  logger.info('[Bootstrap] OTP cleanup job started');

  const auditIpMaskJob = new AuditIpMaskJob(prisma, env.AUDIT_IP_RETENTION_DAYS);
  auditIpMaskJob.start();
  logger.info('[Bootstrap] Audit IP retention job started');

  const retentionJob = new RetentionJob(prisma);
  retentionJob.start();
  logger.info('[Bootstrap] Data retention job started');

  const emailOutboxWorker = new EmailOutboxWorker(
    new PrismaEmailOutboxRepository(prisma),
    new ResendApiClient({
      apiKey: env.RESEND_API_KEY,
      baseUrl: env.RESEND_API_URL,
      fromAddress: env.EMAIL_FROM_ADDRESS,
      fromName: env.EMAIL_FROM_NAME,
      ...(env.EMAIL_REPLY_TO && { replyTo: env.EMAIL_REPLY_TO }),
    }),
    env.EMAIL_FROM_NAME,
    outboxPayloadKeyRing,
  );
  emailOutboxWorker.start();
  logger.info('[Bootstrap] Email outbox worker started');

  // Step 5: Start HTTP server
  const app = createHttpServer(env, container);
  app.listen(env.PORT);
  logger.info({ port: env.PORT }, `[Bootstrap] HTTP server listening on port ${env.PORT}`);

  // Private Interaction API: separate listener, never routed publicly.
  const internalApp = createInternalServer(env, container);
  internalApp.listen({ port: env.INTERNAL_API_PORT, hostname: env.INTERNAL_API_HOST });
  logger.info({ host: env.INTERNAL_API_HOST, port: env.INTERNAL_API_PORT }, '[Bootstrap] Interaction API listening (private)');

  // Step 6: Start gRPC server
  // Defer gRPC import to avoid loading proto unnecessarily in tests
  const { createGrpcServer, shutdownGrpcServer } = await import('./adapters/inbound/grpc/grpc-server.js');
  const { createGrpcHandlers } = await import('./adapters/inbound/grpc/grpc-handlers.js');
  const { addIdentityV1Services } = await import('./adapters/inbound/grpc/identity-v1.js');

  const grpcHandlers = createGrpcHandlers(container);
  const allowedCallerIdentities = env.GRPC_ALLOWED_CALLER_IDENTITIES.split(',').map((s) => s.trim()).filter(Boolean);
  if (env.NODE_ENV === 'production') {
    const mtlsConfigured = !!(env.GRPC_TLS_CERT_PATH && env.GRPC_TLS_KEY_PATH && env.GRPC_TLS_CA_PATH);
    if (!mtlsConfigured || allowedCallerIdentities.length === 0) {
      logger.warn('[Security] Running production gRPC without mTLS! Traffic is protected only by the shared SERVICE_SECRET. This is acceptable only if the network is isolated (e.g. single-node K3s cluster).');
    }
  }
  const methodScopes = env.GRPC_METHOD_SCOPES_JSON;
  const grpcConfig = {
    serviceSecret: serviceSecretKeyRing,
    ...(env.GRPC_TLS_CERT_PATH && { tlsCertPath: env.GRPC_TLS_CERT_PATH }),
    ...(env.GRPC_TLS_KEY_PATH && { tlsKeyPath: env.GRPC_TLS_KEY_PATH }),
    ...(env.GRPC_TLS_CA_PATH && { tlsCaPath: env.GRPC_TLS_CA_PATH }),
    allowedCallerIdentities,
    ...(methodScopes && { methodScopes }),
    ...(env.GRPC_CALLER_CLIENTS_JSON && { callerClients: env.GRPC_CALLER_CLIENTS_JSON }),
    maxDeadlineMs: env.GRPC_MAX_DEADLINE_MS,
  };
  const { server: grpcServer } = await createGrpcServer(env.GRPC_PORT, grpcConfig, grpcHandlers, (server) => addIdentityV1Services(server, grpcConfig, {
    users: container.userRepo,
    tokens: container.oidc.queries,
    clients: container.oidc.clients,
    revocation: container.oidc.revocation,
    idempotency: container.idempotencyStore,
    audit: container.auditRepo,
  }));
  logger.info({ port: env.GRPC_PORT }, `[Bootstrap] gRPC server listening on port ${env.GRPC_PORT}`);

  logger.info('✅ Auth Service is fully operational');

  // Step 7: Graceful shutdown
  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, '[Shutdown] Graceful shutdown initiated...');

    try {
      // Stop accepting new HTTP connections and gRPC calls
      await app.server?.stop();
      await internalApp.server?.stop();
      logger.info('[Shutdown] HTTP servers stopped');
      await shutdownGrpcServer(grpcServer);
      logger.info('[Shutdown] gRPC server stopped');

      // Stop background jobs first
      otpCleanupJob.stop();
      logger.info('[Shutdown] OTP cleanup job stopped');
      auditIpMaskJob.stop();
      logger.info('[Shutdown] Audit IP retention job stopped');
      retentionJob.stop();
      emailOutboxWorker.stop();
      logger.info('[Shutdown] Email outbox worker stopped');

      // Flush Redis connections
      await disconnectRedis();
      logger.info('[Shutdown] Redis disconnected');

      // Flush telemetry
      await shutdownTracing().catch(() => undefined);
      await shutdownMetrics().catch(() => undefined);

      // Close Prisma / pg pool
      await disconnectPrisma();
      logger.info('[Shutdown] Database disconnected');

      logger.info('[Shutdown] Graceful shutdown complete');
      process.exit(0);
    } catch (err) {
      logger.error({ err }, '[Shutdown] Error during shutdown');
      process.exit(1);
    }
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));

  // Catch uncaught exceptions — log and crash loudly
  process.on('uncaughtException', (err) => {
    logger.fatal({ err }, '[Fatal] Uncaught exception — crashing');
    process.exit(1);
  });

  process.on('unhandledRejection', (reason) => {
    logger.fatal({ reason }, '[Fatal] Unhandled promise rejection — crashing');
    process.exit(1);
  });
}

bootstrap().catch((err) => {
  logger.fatal({ err }, '[Fatal] Bootstrap failed');
  process.exit(1);
});
