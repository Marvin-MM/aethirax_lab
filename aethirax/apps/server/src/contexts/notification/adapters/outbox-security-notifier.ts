/**
 * Security notifications through the transactional e-mail outbox (§10.5).
 *
 * Every notification carries a 12-digit "this wasn't me" report code
 * (§10.2), issued per recipient. Codes (report, cancellation, revert) are
 * encrypted in the outbox payload and redacted once the row is delivered.
 * One outbox row per (type, event, recipient): re-enqueueing the same
 * trigger is a no-op.
 */
import type { IEmailOutboxRepository } from '../../../ports/outbound/index.js';
import type { ISecurityNotifier } from '../ports/security-notifier.port.js';
import type { SecurityNotification } from '../domain/security-notification.js';
import { encryptOutboxSecret } from '../../../adapters/outbound/notification/outbox-payload-crypto.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';
import { formatSecurityCode } from '../../recovery/domain/security-code.js';

export const SECURITY_NOTIFICATION_TEMPLATE = 'security_notification';

/** Issues a report code for a notification recipient (the "this wasn't me" flow). */
export interface IReportCodeIssuer {
  issue(userId: string, purpose: 'report', refId: string): Promise<string>;
}

export class OutboxSecurityNotifier implements ISecurityNotifier {
  constructor(
    private readonly outbox: IEmailOutboxRepository,
    private readonly options: { reportCodes?: IReportCodeIssuer; payloadKey?: KeyLike } = {},
  ) {}

  async notify(notification: SecurityNotification): Promise<void> {
    const recipients = [...new Set(notification.recipients.map((r) => r.toLowerCase()))];
    const { reportCodes, payloadKey } = this.options;
    for (const to of recipients) {
      const payload: Record<string, unknown> = {
        type: notification.type,
        occurredAt: notification.occurredAt.toISOString(),
        details: notification.details ?? {},
      };
      if (payloadKey) {
        if (reportCodes) {
          const code = await reportCodes.issue(notification.userId, 'report', notification.eventId);
          payload['reportCodeEncrypted'] = await encryptOutboxSecret(formatSecurityCode(code), payloadKey);
        }
        if (notification.codes?.cancelCode) {
          payload['cancelCodeEncrypted'] = await encryptOutboxSecret(formatSecurityCode(notification.codes.cancelCode), payloadKey);
        }
        if (notification.codes?.revertCode) {
          payload['revertCodeEncrypted'] = await encryptOutboxSecret(formatSecurityCode(notification.codes.revertCode), payloadKey);
        }
      }
      await this.outbox.enqueue({
        toAddress: to,
        template: SECURITY_NOTIFICATION_TEMPLATE,
        payload,
        idempotencyKey: `sec:${notification.type}:${notification.eventId}:${to}`.slice(0, 100),
      });
    }
  }
}
