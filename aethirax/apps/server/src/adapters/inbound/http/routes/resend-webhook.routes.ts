import Elysia from 'elysia';
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { PrismaClientType } from '../../../outbound/persistence/prisma-client.js';

const MAX_CLOCK_SKEW_SECONDS = 5 * 60;
const TRACKED_EVENTS = new Set(['email.sent', 'email.delivered', 'email.delivery_delayed', 'email.bounced', 'email.complained', 'email.failed', 'email.suppressed']);

function verifySignature(payload: string, headers: Headers, secret: string): string {
  const eventId = headers.get('svix-id');
  const timestamp = headers.get('svix-timestamp');
  const signatures = headers.get('svix-signature');
  if (!eventId || !timestamp || !signatures) throw new Error('Missing signature');
  const timestampSeconds = Number(timestamp);
  if (!Number.isFinite(timestampSeconds) || Math.abs(Date.now() / 1000 - timestampSeconds) > MAX_CLOCK_SKEW_SECONDS) throw new Error('Stale signature');
  const key = Buffer.from(secret.startsWith('whsec_') ? secret.slice(6) : secret, 'base64');
  const expected = createHmac('sha256', key).update(`${eventId}.${timestamp}.${payload}`).digest();
  const valid = signatures.split(' ').some((candidate) => {
    const supplied = Buffer.from(candidate.startsWith('v1,') ? candidate.slice(3) : '', 'base64');
    return supplied.length === expected.length && timingSafeEqual(supplied, expected);
  });
  if (!valid) throw new Error('Invalid signature');
  return eventId;
}

export function createResendWebhookRoutes(deps: { prisma: PrismaClientType; webhookSecret?: string }) {
  return new Elysia().post('/api/v1/webhooks/resend', async ({ request, set }) => {
    if (!deps.webhookSecret) {
      set.status = 503;
      return { success: false, error: { code: 'WEBHOOK_NOT_CONFIGURED', message: 'Webhook receiver unavailable' } };
    }
    const payload = await request.text();
    let eventId: string;
    try { eventId = verifySignature(payload, request.headers, deps.webhookSecret); } catch {
      set.status = 400;
      return { success: false, error: { code: 'INVALID_WEBHOOK', message: 'Invalid webhook' } };
    }
    let event: { type?: string; created_at?: string; data?: { email_id?: string; bounce?: { type?: string; subType?: string } } };
    try { event = JSON.parse(payload) as typeof event; } catch {
      set.status = 400;
      return { success: false, error: { code: 'INVALID_WEBHOOK', message: 'Invalid webhook' } };
    }
    if (!event.type || !TRACKED_EVENTS.has(event.type)) return { success: true };
    const occurredAt = new Date(event.created_at ?? Date.now());
    if (Number.isNaN(occurredAt.getTime())) {
      set.status = 400;
      return { success: false, error: { code: 'INVALID_WEBHOOK', message: 'Invalid webhook' } };
    }
    const metadata = event.data?.bounce ? { bounceType: event.data.bounce.type ?? null, bounceSubType: event.data.bounce.subType ?? null } : null;
    await deps.prisma.$executeRaw`
      INSERT INTO email_delivery_events (id, provider_event_id, provider_message_id, event_type, occurred_at, metadata)
      VALUES (${crypto.randomUUID()}::uuid, ${eventId}, ${event.data?.email_id ?? null}, ${event.type}, ${occurredAt}, ${metadata ? JSON.stringify(metadata) : null}::jsonb)
      ON CONFLICT (provider_event_id) DO NOTHING
    `;
    return { success: true };
  }, { parse: 'none' });
}
