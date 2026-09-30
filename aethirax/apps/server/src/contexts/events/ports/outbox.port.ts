/**
 * Transactional event outbox (§12.1) for non-e-mail side effects
 * (webhooks, OIDC back-channel logout). E-mail keeps its dedicated
 * repository (same table, kind = 'email').
 */
export type OutboxEventKind = 'email' | 'webhook' | 'backchannel_logout';

export interface EnqueueOutboxEvent {
  kind: Exclude<OutboxEventKind, 'email'>;
  /** Stable domain-event id (webhook envelopes; consumers dedupe on it). */
  eventId?: string;
  payload: Record<string, unknown>;
  /** Duplicate enqueue with the same key is a no-op. */
  idempotencyKey?: string;
  availableAt?: Date;
}

export interface IOutboxEventRepository {
  enqueue(event: EnqueueOutboxEvent, tx?: unknown): Promise<void>;
}
