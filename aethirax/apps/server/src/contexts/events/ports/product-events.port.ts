/**
 * Events published to products (webhooks, §12). Emitted in the same unit of
 * work as the change that caused them; delivery is asynchronous.
 */
export type ProductEventType =
  | 'user.security_lockdown'
  | 'user.deletion_scheduled'
  | 'user.deletion_cancelled'
  | 'user.deleted'
  | 'user.email_changed'
  | 'user.credentials_reset';

export interface ProductEvent {
  type: ProductEventType;
  userId: string;
  occurredAt: Date;
  data?: Record<string, unknown>;
}

export interface IProductEventPublisher {
  publish(event: ProductEvent): Promise<void>;
}
