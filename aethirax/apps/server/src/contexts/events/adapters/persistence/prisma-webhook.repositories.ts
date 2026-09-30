import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type {
  DeliveryAttempt,
  DeliveryClaim,
  IDeliveryLog,
  IDeliveryOutbox,
  IWebhookSubscriptionRepository,
  StoredWebhookSecret,
  WebhookSubscription,
} from '../../ports/webhook.ports.js';

type SubscriptionRow = Awaited<ReturnType<PrismaClientType['webhookSubscription']['create']>>;

function toSubscription(row: SubscriptionRow): WebhookSubscription {
  return { id: row.id, clientInternalId: row.client_id, url: row.url, eventTypes: row.event_types, status: row.status, createdAt: row.created_at };
}

export class PrismaWebhookSubscriptionRepository implements IWebhookSubscriptionRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: { clientInternalId: string; url: string; eventTypes: string[] }): Promise<WebhookSubscription> {
    return toSubscription(await this.prisma.webhookSubscription.create({ data: { client_id: input.clientInternalId, url: input.url, event_types: input.eventTypes } }));
  }

  async findById(id: string): Promise<WebhookSubscription | null> {
    const row = await this.prisma.webhookSubscription.findUnique({ where: { id } });
    return row ? toSubscription(row) : null;
  }

  async listByClient(clientInternalId: string): Promise<WebhookSubscription[]> {
    return (await this.prisma.webhookSubscription.findMany({ where: { client_id: clientInternalId }, orderBy: { created_at: 'asc' } })).map(toSubscription);
  }

  async listActiveForEvent(type: string, clientInternalIds: readonly string[]): Promise<WebhookSubscription[]> {
    if (clientInternalIds.length === 0) return [];
    const rows = await this.prisma.webhookSubscription.findMany({
      where: { status: 'active', event_types: { has: type }, client_id: { in: [...clientInternalIds] }, client: { status: 'active' } },
    });
    return rows.map(toSubscription);
  }

  async setStatus(id: string, status: 'active' | 'disabled'): Promise<boolean> {
    return (await this.prisma.webhookSubscription.updateMany({ where: { id }, data: { status } })).count === 1;
  }

  async addSecret(subscriptionId: string, secret: { kid: string; secretEncrypted: string }): Promise<void> {
    await this.prisma.webhookSubscriptionSecret.create({ data: { subscription_id: subscriptionId, kid: secret.kid, secret_encrypted: secret.secretEncrypted } });
  }

  async activeSecrets(subscriptionId: string, now: Date): Promise<StoredWebhookSecret[]> {
    const rows = await this.prisma.webhookSubscriptionSecret.findMany({
      where: { subscription_id: subscriptionId, revoked_at: null, OR: [{ expires_at: null }, { expires_at: { gt: now } }] },
      orderBy: { created_at: 'desc' },
      take: 2,
    });
    return rows.map((r) => ({ kid: r.kid, secretEncrypted: r.secret_encrypted, createdAt: r.created_at }));
  }

  async expireSecretsExcept(subscriptionId: string, keepKids: readonly string[], at: Date): Promise<void> {
    await this.prisma.webhookSubscriptionSecret.updateMany({
      where: { subscription_id: subscriptionId, kid: { notIn: [...keepKids] }, revoked_at: null, OR: [{ expires_at: null }, { expires_at: { gt: at } }] },
      data: { expires_at: at },
    });
  }

  async clientsWithGrants(userId: string): Promise<string[]> {
    const rows = await this.prisma.oAuthGrant.findMany({ where: { user_id: userId }, distinct: ['client_id'], select: { client_id: true } });
    return rows.map((r) => r.client_id);
  }
}

type ClaimRow = { id: string; kind: 'webhook' | 'backchannel_logout'; event_id: string | null; payload: unknown; attempts: number; created_at: Date };

export class PrismaDeliveryOutbox implements IDeliveryOutbox {
  constructor(private readonly prisma: PrismaClientType, private readonly leaseMinutes = 5) {}

  async claim(limit: number): Promise<DeliveryClaim[]> {
    return this.prisma.$transaction(async (tx) => {
      const rows = await tx.$queryRaw<ClaimRow[]>`
        SELECT id, kind, event_id, payload, attempts, created_at
        FROM outbox_events
        WHERE kind IN ('webhook', 'backchannel_logout')
          AND ((status = 'pending' AND available_at <= NOW())
            OR (status = 'processing' AND locked_at < NOW() - make_interval(mins => ${this.leaseMinutes})))
        ORDER BY available_at ASC
        LIMIT ${limit}
        FOR UPDATE SKIP LOCKED`;
      if (rows.length === 0) return [];
      const claims: DeliveryClaim[] = [];
      for (const row of rows) {
        const leaseId = crypto.randomUUID();
        await tx.outboxEvent.update({ where: { id: row.id }, data: { status: 'processing', locked_at: new Date(), lease_id: leaseId } });
        claims.push({ id: row.id, kind: row.kind, eventId: row.event_id, payload: row.payload as Record<string, unknown>, attempts: row.attempts, createdAt: row.created_at, leaseId });
      }
      return claims;
    });
  }

  async markDelivered(id: string, leaseId: string, redactedPayload: Record<string, unknown>): Promise<boolean> {
    const { count } = await this.prisma.outboxEvent.updateMany({
      where: { id, lease_id: leaseId, status: 'processing' },
      data: { status: 'sent', sent_at: new Date(), locked_at: null, lease_id: null, attempts: { increment: 1 }, payload: redactedPayload as never },
    });
    return count === 1;
  }

  async markRetry(id: string, leaseId: string, error: string, nextAttemptAt: Date): Promise<boolean> {
    const { count } = await this.prisma.outboxEvent.updateMany({
      where: { id, lease_id: leaseId, status: 'processing' },
      data: { status: 'pending', available_at: nextAttemptAt, locked_at: null, lease_id: null, attempts: { increment: 1 }, last_error: error.slice(0, 2000) },
    });
    return count === 1;
  }

  async markDeadLetter(id: string, leaseId: string, error: string, redactedPayload: Record<string, unknown>): Promise<boolean> {
    const { count } = await this.prisma.outboxEvent.updateMany({
      where: { id, lease_id: leaseId, status: 'processing' },
      data: { status: 'dead_letter', locked_at: null, lease_id: null, attempts: { increment: 1 }, last_error: error.slice(0, 2000), payload: redactedPayload as never },
    });
    return count === 1;
  }
}

export class PrismaDeliveryLog implements IDeliveryLog {
  constructor(private readonly prisma: PrismaClientType) {}

  async record(a: DeliveryAttempt): Promise<void> {
    await this.prisma.webhookDelivery.create({
      data: {
        outbox_event_id: a.outboxEventId,
        kind: a.kind,
        subscription_id: a.subscriptionId,
        client_id: a.clientId,
        event_id: a.eventId,
        attempt: a.attempt,
        status: a.status,
        response_status: a.responseStatus,
        duration_ms: a.durationMs,
        next_attempt_at: a.nextAttemptAt,
        delivered_at: a.status === 'succeeded' ? new Date() : null,
        last_error: a.error?.slice(0, 500) ?? null,
      },
    });
  }
}
