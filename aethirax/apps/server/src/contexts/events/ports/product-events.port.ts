/**
 * Events published to products (webhooks, §12). Emitted in the same unit of
 * work as the change that caused them; delivery is asynchronous.
 */
export type ProductEventType =
  | 'user.updated'
  | 'user.email_changed'
  | 'user.deletion_scheduled'
  | 'user.deleted'
  | 'user.security_lockdown'
  | 'session.revoked'
  | 'grant.revoked'
  // Audit-only (not a webhook event type):
  | 'user.deletion_cancelled';

export interface ProductEvent {
  type: ProductEventType;
  userId: string;
  occurredAt: Date;
  /** Minimal, non-secret payload. */
  data?: Record<string, unknown>;
  /** Stable id (defaults to a fresh UUID). */
  eventId?: string;
  /** Receiving clients (internal ids); defaults to every client with a grant for the user. */
  audience?: string[];
}

export interface IProductEventPublisher {
  publish(event: ProductEvent): Promise<void>;
  /** Clients that would receive events about this user (computed before a hard delete). */
  audienceFor?(userId: string): Promise<string[]>;
}
