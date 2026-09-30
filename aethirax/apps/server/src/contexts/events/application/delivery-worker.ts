/**
 * Delivers webhook and back-channel logout outbox rows (§12.2–§12.4).
 *
 * - Rows are claimed with `FOR UPDATE SKIP LOCKED` and a lease token; every
 *   state change is conditional on the lease, so two workers never deliver
 *   the same row twice (a crashed worker's lease expires and the row is
 *   retried — at-least-once).
 * - Webhooks: the stored envelope is the body (so `event_id` and the body
 *   are identical on every retry); each attempt is signed with the newest
 *   subscription secret and a fresh timestamp.
 * - Back-channel logout: `logout_token` POSTed as
 *   application/x-www-form-urlencoded; the encrypted token is redacted once
 *   the row reaches a terminal state.
 * - Retries with exponential backoff for up to 24 hours, then dead-letter.
 *   A target refused by the SSRF guard is dead-lettered at once.
 * - Every attempt is recorded (status code, duration; never the body).
 */
import { EVENT_ID_HEADER, DELIVERY_RETRY_WINDOW_MS, nextRetryDelayMs, SIGNATURE_HEADER, signWebhook, type WebhookEnvelope } from '../domain/webhook.js';
import type { DeliveryClaim, IDeliveryLog, IDeliveryOutbox, IWebhookSubscriptionRepository } from '../ports/webhook.ports.js';
import type { WebhookSubscriptionService } from './webhook-subscription.service.js';
import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import { decryptWithKeyRing } from '../../../shared/crypto/encryption.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';
import { AuditEventType } from '../../../shared/types/index.js';

export interface OutboundHttp {
  post(url: string, body: string, headers: Record<string, string>): Promise<{ status: number; durationMs: number }>;
}

/** Errors that will not succeed on retry (e.g. an SSRF-refused target). */
export type PermanentFailureCheck = (err: unknown) => boolean;

interface Target {
  url: string;
  body: string;
  headers: Record<string, string>;
  subscriptionId: string | null;
  clientId: string | null;
}

class PermanentDeliveryError extends Error {}

export class DeliveryWorker {
  private running = false;

  constructor(
    private readonly deps: {
      outbox: IDeliveryOutbox;
      log: IDeliveryLog;
      subscriptions: IWebhookSubscriptionRepository;
      secrets: WebhookSubscriptionService;
      http: OutboundHttp;
      isPermanent: PermanentFailureCheck;
      payloadKey: KeyLike;
      audit: IAuditLogRepository;
      batchSize?: number;
    },
  ) {}

  /** One polling cycle; returns the number of rows processed. */
  async runOnce(now: () => Date = () => new Date()): Promise<number> {
    if (this.running) return 0;
    this.running = true;
    try {
      const claims = await this.deps.outbox.claim(this.deps.batchSize ?? 20);
      for (const claim of claims) await this.deliver(claim, now());
      return claims.length;
    } finally {
      this.running = false;
    }
  }

  private async deliver(claim: DeliveryClaim, now: Date): Promise<void> {
    const attempt = claim.attempts + 1;
    let target: Target | null = null;
    try {
      target = await this.target(claim);
      const res = await this.deps.http.post(target.url, target.body, target.headers);
      if (res.status >= 200 && res.status < 300) {
        await this.deps.outbox.markDelivered(claim.id, claim.leaseId, this.redact(claim));
        await this.record(claim, target, attempt, 'succeeded', res.status, res.durationMs, null, null);
        return;
      }
      await this.fail(claim, target, attempt, now, `HTTP ${res.status}`, res.status, res.durationMs, false);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      await this.fail(claim, target, attempt, now, message, null, null, err instanceof PermanentDeliveryError || this.deps.isPermanent(err));
    }
  }

  private async fail(claim: DeliveryClaim, target: Target | null, attempt: number, now: Date, error: string, status: number | null, durationMs: number | null, permanent: boolean): Promise<void> {
    const expired = now.getTime() - claim.createdAt.getTime() >= DELIVERY_RETRY_WINDOW_MS;
    if (permanent || expired) {
      await this.deps.outbox.markDeadLetter(claim.id, claim.leaseId, error, this.redact(claim));
      await this.record(claim, target, attempt, 'dead_letter', status, durationMs, null, error);
      void this.deps.audit.create({
        id: crypto.randomUUID(),
        userId: null,
        eventType: AuditEventType.EVENT_DELIVERY_DEAD_LETTERED,
        ipAddress: 'system',
        userAgent: 'aethirax',
        actorType: 'system',
        severity: 'warning',
        metadata: { outboxEventId: claim.id, kind: claim.kind, eventId: claim.eventId, subscriptionId: target?.subscriptionId ?? null, clientId: target?.clientId ?? null, reason: permanent ? 'permanent' : 'retry_window_exhausted' },
      });
      return;
    }
    const nextAt = new Date(now.getTime() + nextRetryDelayMs(attempt));
    await this.deps.outbox.markRetry(claim.id, claim.leaseId, error, nextAt);
    await this.record(claim, target, attempt, 'failed', status, durationMs, nextAt, error);
  }

  private async target(claim: DeliveryClaim): Promise<Target> {
    if (claim.kind === 'webhook') {
      const subscriptionId = String(claim.payload['subscriptionId'] ?? '');
      const subscription = await this.deps.subscriptions.findById(subscriptionId);
      if (!subscription || subscription.status !== 'active') throw new PermanentDeliveryError('subscription disabled or removed');
      const secret = await this.deps.secrets.signingSecret(subscription.id);
      if (!secret) throw new PermanentDeliveryError('subscription has no active signing secret');
      const envelope = claim.payload['envelope'] as WebhookEnvelope;
      const body = JSON.stringify(envelope);
      return {
        url: subscription.url,
        body,
        headers: {
          'Content-Type': 'application/json',
          [EVENT_ID_HEADER]: envelope.event_id,
          [SIGNATURE_HEADER]: signWebhook(body, secret),
        },
        subscriptionId: subscription.id,
        clientId: null,
      };
    }
    const encrypted = claim.payload['logoutTokenEncrypted'];
    if (typeof encrypted !== 'string') throw new PermanentDeliveryError('logout token missing (already redacted)');
    const logoutToken = await decryptWithKeyRing(encrypted, this.deps.payloadKey);
    return {
      url: String(claim.payload['uri']),
      body: new URLSearchParams({ logout_token: logoutToken }).toString(),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      subscriptionId: null,
      clientId: typeof claim.payload['clientId'] === 'string' ? claim.payload['clientId'] : null,
    };
  }

  /** Terminal states keep no credentials at rest. */
  private redact(claim: DeliveryClaim): Record<string, unknown> {
    if (claim.kind !== 'backchannel_logout') return claim.payload;
    return { ...claim.payload, logoutTokenEncrypted: '[REDACTED]' };
  }

  private async record(claim: DeliveryClaim, target: Target | null, attempt: number, status: 'succeeded' | 'failed' | 'dead_letter', responseStatus: number | null, durationMs: number | null, nextAttemptAt: Date | null, error: string | null): Promise<void> {
    await this.deps.log.record({
      outboxEventId: claim.id,
      kind: claim.kind,
      subscriptionId: target?.subscriptionId ?? (typeof claim.payload['subscriptionId'] === 'string' ? claim.payload['subscriptionId'] : null),
      clientId: target?.clientId ?? null,
      eventId: claim.eventId,
      attempt,
      status,
      responseStatus,
      durationMs,
      nextAttemptAt,
      error,
    }).catch(() => undefined);
  }
}
