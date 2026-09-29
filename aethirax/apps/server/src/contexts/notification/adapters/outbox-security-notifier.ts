import type { IEmailOutboxRepository } from '../../../ports/outbound/index.js';
import type { ISecurityNotifier } from '../ports/security-notifier.port.js';
import type { SecurityNotification } from '../domain/security-notification.js';

export const SECURITY_NOTIFICATION_TEMPLATE = 'security_notification';

export class OutboxSecurityNotifier implements ISecurityNotifier {
  constructor(private readonly outbox: IEmailOutboxRepository) {}

  async notify(notification: SecurityNotification): Promise<void> {
    const recipients = [...new Set(notification.recipients.map((r) => r.toLowerCase()))];
    for (const to of recipients) {
      await this.outbox.enqueue({
        toAddress: to,
        template: SECURITY_NOTIFICATION_TEMPLATE,
        payload: {
          type: notification.type,
          occurredAt: notification.occurredAt.toISOString(),
          details: notification.details ?? {},
        },
        idempotencyKey: `sec:${notification.type}:${notification.eventId}:${to}`.slice(0, 100),
      });
    }
  }
}
