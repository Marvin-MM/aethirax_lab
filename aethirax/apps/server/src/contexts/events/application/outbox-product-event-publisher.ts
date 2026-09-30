/**
 * Product event fan-out (§12.2): one outbox row per matching subscription,
 * every row of an event carrying the same `event_id`.
 *
 * Audience: only clients that hold or held a grant for the user receive
 * events about that user (a product never learns about accounts it has no
 * relationship with). Callers that delete the relationship first (hard
 * delete) pass the audience computed beforehand.
 */
import { isWebhookEventType, type WebhookEnvelope } from '../domain/webhook.js';
import type { IOutboxEventRepository } from '../ports/outbox.port.js';
import type { IProductEventPublisher, ProductEvent } from '../ports/product-events.port.js';
import type { IWebhookSubscriptionRepository } from '../ports/webhook.ports.js';

export class OutboxProductEventPublisher implements IProductEventPublisher {
  constructor(
    private readonly subscriptions: IWebhookSubscriptionRepository,
    private readonly outbox: IOutboxEventRepository,
    /** Also records every event (audit trail). */
    private readonly trail?: IProductEventPublisher,
  ) {}

  audienceFor(userId: string): Promise<string[]> {
    return this.subscriptions.clientsWithGrants(userId);
  }

  async publish(event: ProductEvent): Promise<void> {
    await this.trail?.publish(event);
    if (!isWebhookEventType(event.type)) return;
    const audience = event.audience ?? (await this.subscriptions.clientsWithGrants(event.userId));
    const targets = await this.subscriptions.listActiveForEvent(event.type, audience);
    if (targets.length === 0) return;
    const envelope: WebhookEnvelope = {
      event_id: event.eventId ?? crypto.randomUUID(),
      type: event.type,
      occurred_at: event.occurredAt.toISOString(),
      sub: event.userId,
      data: event.data ?? {},
    };
    for (const subscription of targets) {
      await this.outbox.enqueue({
        kind: 'webhook',
        eventId: envelope.event_id,
        payload: { subscriptionId: subscription.id, envelope: envelope as unknown as Record<string, unknown> },
        idempotencyKey: `wh:${subscription.id}:${envelope.event_id}`,
      });
    }
  }
}
