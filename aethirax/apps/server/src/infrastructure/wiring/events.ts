/**
 * Events wiring (§12): webhook subscriptions, product-event fan-out, and the
 * delivery worker for webhook and back-channel logout outbox rows.
 */
import type { Env } from '../config/env.js';
import type { PrismaClientType } from '../../adapters/outbound/persistence/prisma-client.js';
import type { IAuditLogRepository } from '../../ports/outbound/index.js';
import { resolveKeyRing, type KeyLike } from '../../shared/crypto/key-ring.js';
import { PrismaOutboxEventRepository } from '../../contexts/events/adapters/persistence/prisma-outbox-event.repository.js';
import {
  PrismaDeliveryLog,
  PrismaDeliveryOutbox,
  PrismaWebhookSubscriptionRepository,
} from '../../contexts/events/adapters/persistence/prisma-webhook.repositories.js';
import { AuditProductEventPublisher } from '../../contexts/events/adapters/audit-product-event-publisher.js';
import { OutboundTargetBlockedError, SafeHttpClient } from '../../contexts/events/adapters/http/safe-http-client.js';
import { OutboxProductEventPublisher } from '../../contexts/events/application/outbox-product-event-publisher.js';
import { WebhookSubscriptionService } from '../../contexts/events/application/webhook-subscription.service.js';
import { DeliveryWorker } from '../../contexts/events/application/delivery-worker.js';

export interface EventServices {
  publisher: OutboxProductEventPublisher;
  subscriptionRepo: PrismaWebhookSubscriptionRepository;
  subscriptions: WebhookSubscriptionService;
  worker: DeliveryWorker;
}

export function wireEvents(params: { env: Env; prisma: PrismaClientType; audit: IAuditLogRepository; outboxPayloadKey: KeyLike }): EventServices {
  const { env, prisma, audit } = params;
  const subscriptionRepo = new PrismaWebhookSubscriptionRepository(prisma);
  const secretKey = resolveKeyRing({
    ringJson: env.WEBHOOK_SECRET_KEY_RING,
    currentSecret: env.WEBHOOK_SECRET_ENCRYPTION_KEY ?? env.ENCRYPTION_KEY,
  });
  const subscriptions = new WebhookSubscriptionService(subscriptionRepo, secretKey, { allowPrivateTargets: env.WEBHOOK_ALLOW_PRIVATE_TARGETS });
  const publisher = new OutboxProductEventPublisher(subscriptionRepo, new PrismaOutboxEventRepository(prisma), new AuditProductEventPublisher(audit));
  const worker = new DeliveryWorker({
    outbox: new PrismaDeliveryOutbox(prisma),
    log: new PrismaDeliveryLog(prisma),
    subscriptions: subscriptionRepo,
    secrets: subscriptions,
    http: new SafeHttpClient({ allowPrivateTargets: env.WEBHOOK_ALLOW_PRIVATE_TARGETS, timeoutMs: env.WEBHOOK_TIMEOUT_MS }),
    isPermanent: (err) => err instanceof OutboundTargetBlockedError,
    payloadKey: params.outboxPayloadKey,
    audit,
  });
  return { publisher, subscriptionRepo, subscriptions, worker };
}
