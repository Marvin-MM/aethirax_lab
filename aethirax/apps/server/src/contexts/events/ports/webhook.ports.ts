import type { OutboxEventKind } from './outbox.port.js';

export interface WebhookSubscription {
  id: string;
  clientInternalId: string;
  url: string;
  eventTypes: string[];
  status: 'active' | 'disabled';
  createdAt: Date;
}

export interface StoredWebhookSecret {
  kid: string;
  secretEncrypted: string;
  createdAt: Date;
}

export interface IWebhookSubscriptionRepository {
  create(input: { clientInternalId: string; url: string; eventTypes: string[] }): Promise<WebhookSubscription>;
  findById(id: string): Promise<WebhookSubscription | null>;
  listByClient(clientInternalId: string): Promise<WebhookSubscription[]>;
  /** Active subscriptions for an event type, restricted to the given clients. */
  listActiveForEvent(type: string, clientInternalIds: readonly string[]): Promise<WebhookSubscription[]>;
  setStatus(id: string, status: 'active' | 'disabled'): Promise<boolean>;
  addSecret(subscriptionId: string, secret: { kid: string; secretEncrypted: string }): Promise<void>;
  /** Unrevoked, unexpired secrets, newest first. */
  activeSecrets(subscriptionId: string, now: Date): Promise<StoredWebhookSecret[]>;
  /** Rotation: every secret except `keepKids` expires at `at`. */
  expireSecretsExcept(subscriptionId: string, keepKids: readonly string[], at: Date): Promise<void>;
  /** OAuth clients (internal ids) that hold or held a grant for the user: the event audience. */
  clientsWithGrants(userId: string): Promise<string[]>;
}

export interface DeliveryClaim {
  id: string;
  kind: Exclude<OutboxEventKind, 'email'>;
  eventId: string | null;
  payload: Record<string, unknown>;
  attempts: number;
  createdAt: Date;
  leaseId: string;
}

/** Lease-checked delivery state transitions on outbox rows of kind webhook / backchannel_logout. */
export interface IDeliveryOutbox {
  claim(limit: number): Promise<DeliveryClaim[]>;
  markDelivered(id: string, leaseId: string, redactedPayload: Record<string, unknown>): Promise<boolean>;
  markRetry(id: string, leaseId: string, error: string, nextAttemptAt: Date): Promise<boolean>;
  markDeadLetter(id: string, leaseId: string, error: string, redactedPayload: Record<string, unknown>): Promise<boolean>;
}

export interface DeliveryAttempt {
  outboxEventId: string;
  kind: Exclude<OutboxEventKind, 'email'>;
  subscriptionId: string | null;
  clientId: string | null;
  eventId: string | null;
  attempt: number;
  status: 'succeeded' | 'failed' | 'dead_letter';
  responseStatus: number | null;
  durationMs: number | null;
  nextAttemptAt: Date | null;
  error: string | null;
}

export interface IDeliveryLog {
  record(attempt: DeliveryAttempt): Promise<void>;
}
