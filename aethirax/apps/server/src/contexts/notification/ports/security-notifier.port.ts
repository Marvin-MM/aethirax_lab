import type { SecurityNotification } from '../domain/security-notification.js';

export interface ISecurityNotifier {
  /**
   * Enqueues the notification for delivery. Idempotent per
   * (eventId, type, recipient). Pass the unit-of-work transaction when the
   * notification must be written atomically with the triggering change.
   */
  notify(notification: SecurityNotification, tx?: unknown): Promise<void>;
}
