/**
 * Interim publisher until webhook subscriptions exist (Phase 8): records the
 * event in the audit log so it is traceable. Phase 8 replaces it with the
 * outbox fan-out to subscriptions.
 */
import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import { AuditEventType } from '../../../shared/types/index.js';
import type { IProductEventPublisher, ProductEvent } from '../ports/product-events.port.js';

export class AuditProductEventPublisher implements IProductEventPublisher {
  constructor(private readonly audit: IAuditLogRepository) {}

  async publish(event: ProductEvent): Promise<void> {
    await this.audit.create({
      id: crypto.randomUUID(),
      userId: event.userId,
      eventType: AuditEventType.PRODUCT_EVENT_EMITTED,
      ipAddress: 'system',
      userAgent: 'aethirax',
      actorType: 'system',
      metadata: { type: event.type, occurredAt: event.occurredAt.toISOString(), ...(event.data && { data: event.data }) },
    });
  }
}
