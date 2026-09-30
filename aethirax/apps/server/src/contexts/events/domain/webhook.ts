/**
 * Product webhooks (§12.2).
 *
 * Envelope: { event_id, type, occurred_at, sub, data } — minimal, no secrets.
 * Signature header (per attempt):
 *
 *   Aethirax-Signature: t=<unix seconds>,kid=<key id>,v1=<hex HMAC-SHA256(secret, t + "." + raw body)>
 *
 * Receivers verify the HMAC in constant time with the secret for `kid`, and
 * reject timestamps older than 5 minutes (replay window).
 *
 * Delivery contract: at-least-once; consumers dedupe on `event_id` (stable
 * across retries); ordering is not guaranteed; retries for up to 24 hours,
 * then the event is dead-lettered (visible to administrators).
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

export const WEBHOOK_EVENT_TYPES = [
  'user.updated',
  'user.email_changed',
  'user.deletion_scheduled',
  'user.deleted',
  'user.security_lockdown',
  'session.revoked',
  'grant.revoked',
] as const;
export type WebhookEventType = (typeof WEBHOOK_EVENT_TYPES)[number];

export const SIGNATURE_HEADER = 'Aethirax-Signature';
export const EVENT_ID_HEADER = 'Aethirax-Event-Id';
export const SIGNATURE_TOLERANCE_SECONDS = 5 * 60;
/** Retry window before dead-lettering (§12.2). */
export const DELIVERY_RETRY_WINDOW_MS = 24 * 60 * 60 * 1000;

export interface WebhookEnvelope {
  event_id: string;
  type: WebhookEventType;
  occurred_at: string;
  sub: string;
  data: Record<string, unknown>;
}

export function isWebhookEventType(value: string): value is WebhookEventType {
  return (WEBHOOK_EVENT_TYPES as readonly string[]).includes(value);
}

function mac(secret: string, timestamp: number, body: string): string {
  return createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex');
}

export function signWebhook(body: string, secret: { kid: string; value: string }, timestamp: number = Math.floor(Date.now() / 1000)): string {
  return `t=${timestamp},kid=${secret.kid},v1=${mac(secret.value, timestamp, body)}`;
}

/**
 * Receiver-side verification (also used by the tests and documented in the
 * integration guide). `secrets` maps kid → secret for the (up to two)
 * active secrets during a rotation.
 */
export function verifyWebhookSignature(
  header: string | null,
  body: string,
  secrets: Record<string, string>,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): { ok: true; kid: string } | { ok: false; reason: 'malformed' | 'unknown_kid' | 'expired' | 'mismatch' } {
  if (!header) return { ok: false, reason: 'malformed' };
  const parts = Object.fromEntries(header.split(',').map((p) => p.trim().split('=') as [string, string]));
  const t = Number(parts['t']);
  const kid = parts['kid'];
  const v1 = parts['v1'];
  if (!Number.isInteger(t) || !kid || !v1 || !/^[0-9a-f]{64}$/.test(v1)) return { ok: false, reason: 'malformed' };
  const secret = secrets[kid];
  if (!secret) return { ok: false, reason: 'unknown_kid' };
  if (Math.abs(nowSeconds - t) > SIGNATURE_TOLERANCE_SECONDS) return { ok: false, reason: 'expired' };
  const expected = Buffer.from(mac(secret, t, body), 'hex');
  const presented = Buffer.from(v1, 'hex');
  return expected.length === presented.length && timingSafeEqual(expected, presented) ? { ok: true, kid } : { ok: false, reason: 'mismatch' };
}

/** Exponential backoff for delivery retries: 30 s, 1 min, 2 min … capped at 1 h. */
export function nextRetryDelayMs(attempts: number): number {
  return Math.min(30_000 * 2 ** Math.max(0, attempts - 1), 60 * 60 * 1000);
}
