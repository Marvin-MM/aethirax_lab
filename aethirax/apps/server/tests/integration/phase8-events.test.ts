/**
 * Phase 8 — events, signed webhooks and back-channel logout delivery
 * (§12.5), against real PostgreSQL and a local HTTP receiver.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { startHarness, type Harness } from '../regression/harness.js';
import { getPrismaClient } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { verifyWebhookSignature } from '../../src/contexts/events/domain/webhook.js';
import { wireEvents } from '../../src/infrastructure/wiring/events.js';
import { WebhookSubscriptionService } from '../../src/contexts/events/application/webhook-subscription.service.js';
import { PrismaWebhookSubscriptionRepository } from '../../src/contexts/events/adapters/persistence/prisma-webhook.repositories.js';
import { resolveKeyRing } from '../../src/shared/crypto/key-ring.js';
import type { OAuthClient } from '../../src/contexts/oidc/domain/client.js';

interface Received {
  path: string;
  headers: Record<string, string>;
  body: string;
}

let h: Harness;
let receiver: ReturnType<typeof Bun.serve>;
let received: Received[] = [];
let respondWith: (req: Received) => number = () => 204;
let base: string;
let client: OAuthClient;
const prisma = () => getPrismaClient();

beforeAll(async () => {
  h = await startHarness();
  receiver = Bun.serve({
    port: 0,
    hostname: '127.0.0.1',
    fetch: async (req) => {
      const headers: Record<string, string> = {};
      req.headers.forEach((value, key) => { headers[key] = value; });
      const entry = { path: new URL(req.url).pathname, headers, body: await req.text() };
      received.push(entry);
      return new Response('ignored body', { status: respondWith(entry) });
    },
  });
  base = `http://127.0.0.1:${receiver.port}`;
  client = (await h.container.oidc.registration.register({
    name: 'Events RP', type: 'confidential_web', redirectUris: ['https://events.example.test/cb'],
    backchannelLogoutUri: `${base}/backchannel`,
  })).client;
});

beforeEach(() => {
  received = [];
  respondWith = () => 204;
});

afterAll(async () => {
  await receiver.stop(true);
  await h.close();
});

// ---------------------------------------------------------------------------
async function subscribe(path: string, eventTypes: string[] = ['user.updated', 'session.revoked', 'grant.revoked', 'user.security_lockdown']) {
  return h.container.events.subscriptions.create({ clientInternalId: client.id, url: `${base}${path}`, eventTypes });
}

/** A user with a grant for the test client (the event audience). */
async function userWithGrant(prefix: string) {
  const u = await h.createVerifiedUser(prefix);
  const sessions = await h.container.sessionService.list(u.userId);
  await h.container.oidc.grants.create({
    userId: u.userId, clientInternalId: client.id, ssoSessionHandle: sessions[0]!.handle,
    scopes: ['openid'], resources: [], acr: 'urn:aethirax:acr:aal1', amr: ['pwd'], authTime: new Date(),
  });
  return { ...u, sid: sessions[0]!.handle };
}

async function updateProfile(jar: Parameters<Harness['http']>[2] extends infer O ? O extends { jar?: infer J } ? J : never : never, firstName: string) {
  const res = await h.http('PATCH', '/api/v1/auth/profile', { jar, body: { first_name: firstName } });
  expect(res.status).toBe(200);
}

const forPath = (path: string) => received.filter((r) => r.path === path);

async function drain(times = 3) {
  for (let i = 0; i < times; i++) await h.container.events.worker.runOnce();
}

// ---------------------------------------------------------------------------
describe('signed webhooks (§12.2)', () => {
  test('signature round trip; minimal envelope; only clients with a grant for the user receive it', async () => {
    const { secret } = await subscribe('/hooks/basic');
    const { jar, userId } = await userWithGrant('ev-basic');
    // Another user without any grant for this client: no event.
    const stranger = await h.createVerifiedUser('ev-stranger');
    await updateProfile(stranger.jar, 'Nobody');
    await updateProfile(jar, 'Renamed');
    await drain();

    const deliveries = forPath('/hooks/basic');
    expect(deliveries).toHaveLength(1);
    const [d] = deliveries;
    expect(d!.headers['content-type']).toBe('application/json');
    expect(verifyWebhookSignature(d!.headers['aethirax-signature']!, d!.body, { [secret.kid]: secret.value })).toEqual({ ok: true, kid: secret.kid });
    const envelope = JSON.parse(d!.body) as Record<string, unknown>;
    expect(Object.keys(envelope).sort()).toEqual(['data', 'event_id', 'occurred_at', 'sub', 'type']);
    expect(envelope).toMatchObject({ type: 'user.updated', sub: userId, data: { fields: ['firstName'] } });
    expect(d!.headers['aethirax-event-id']).toBe(envelope['event_id'] as string);
    expect(d!.body).not.toMatch(/Renamed|password|secret/i);
  });

  test('retries keep the same event_id and body; attempts are recorded; response bodies are not stored', async () => {
    const { subscription } = await subscribe('/hooks/retry');
    const { jar } = await userWithGrant('ev-retry');
    let calls = 0;
    respondWith = (r) => (r.path === '/hooks/retry' && ++calls === 1 ? 500 : 204);
    await updateProfile(jar, 'Retry');
    await drain(1);
    const row = await prisma().outboxEvent.findFirst({ where: { kind: 'webhook', payload: { path: ['subscriptionId'], equals: subscription.id } } });
    expect(row!.status).toBe('pending');
    expect(row!.available_at.getTime()).toBeGreaterThan(Date.now());
    await prisma().outboxEvent.update({ where: { id: row!.id }, data: { available_at: new Date() } });
    await drain(1);

    const deliveries = forPath('/hooks/retry');
    expect(deliveries).toHaveLength(2);
    expect(deliveries[0]!.headers['aethirax-event-id']).toBe(deliveries[1]!.headers['aethirax-event-id']!);
    expect(deliveries[0]!.body).toBe(deliveries[1]!.body);
    expect((await prisma().outboxEvent.findUnique({ where: { id: row!.id } }))!.status).toBe('sent');
    const attempts = await prisma().webhookDelivery.findMany({ where: { outbox_event_id: row!.id }, orderBy: { attempt: 'asc' } });
    expect(attempts.map((a) => [a.attempt, a.status, a.response_status])).toEqual([[1, 'failed', 500], [2, 'succeeded', 204]]);
    expect(JSON.stringify(attempts)).not.toContain('ignored body');
  });

  test('after the 24 h retry window the event is dead-lettered with admin visibility', async () => {
    const { subscription } = await subscribe('/hooks/dead');
    const { jar } = await userWithGrant('ev-dead');
    respondWith = (r) => (r.path === '/hooks/dead' ? 503 : 204);
    await updateProfile(jar, 'Dead');
    const row = await prisma().outboxEvent.findFirst({ where: { kind: 'webhook', payload: { path: ['subscriptionId'], equals: subscription.id } } });
    await prisma().outboxEvent.update({ where: { id: row!.id }, data: { created_at: new Date(Date.now() - 25 * 60 * 60 * 1000) } });
    await drain(1);
    expect((await prisma().outboxEvent.findUnique({ where: { id: row!.id } }))!.status).toBe('dead_letter');
    expect((await prisma().webhookDelivery.findFirst({ where: { outbox_event_id: row!.id } }))!.status).toBe('dead_letter');
    await Bun.sleep(50);
    expect(await prisma().auditLog.count({ where: { event_type: 'event_delivery_dead_lettered', metadata: { path: ['outboxEventId'], equals: row!.id } } })).toBe(1);
  });

  test('two workers racing never deliver the same row twice', async () => {
    await subscribe('/hooks/race', ['user.updated']);
    const { jar } = await userWithGrant('ev-race');
    for (let i = 0; i < 8; i++) await updateProfile(jar, `Race${i}`);
    const second = wireEvents({ env: h.env, prisma: prisma(), audit: h.container.auditRepo, outboxPayloadKey: resolveKeyRing({ ringJson: h.env.OUTBOX_PAYLOAD_KEY_RING, currentSecret: h.env.OUTBOX_PAYLOAD_ENCRYPTION_KEY ?? h.env.ENCRYPTION_KEY }) });
    await Promise.all([h.container.events.worker.runOnce(), second.worker.runOnce(), h.container.events.worker.runOnce(), second.worker.runOnce()]);
    await drain(2);
    const ids = forPath('/hooks/race').map((r) => r.headers['aethirax-event-id']);
    expect(ids).toHaveLength(8);
    expect(new Set(ids).size).toBe(8);
  });

  test('secret rotation: the newest secret signs, the previous one stays valid for receivers', async () => {
    const { subscription, secret } = await subscribe('/hooks/rotate', ['user.updated']);
    const next = await h.container.events.subscriptions.rotateSecret(subscription.id);
    const { jar } = await userWithGrant('ev-rotate');
    await updateProfile(jar, 'Rotated');
    await drain();
    const [d] = forPath('/hooks/rotate');
    expect(d!.headers['aethirax-signature']).toContain(`kid=${next.kid}`);
    expect(verifyWebhookSignature(d!.headers['aethirax-signature']!, d!.body, { [secret.kid]: secret.value, [next.kid]: next.value }).ok).toBe(true);
    const third = await h.container.events.subscriptions.rotateSecret(subscription.id);
    const active = await new PrismaWebhookSubscriptionRepository(prisma()).activeSecrets(subscription.id, new Date());
    expect(active.map((s) => s.kid).sort()).toEqual([next.kid, third.kid].sort());
  });
});

describe('SSRF protection (§12.4)', () => {
  test('private targets are refused at registration and at send time without the development flag', async () => {
    const strict = new WebhookSubscriptionService(new PrismaWebhookSubscriptionRepository(prisma()), 'k'.repeat(64), { allowPrivateTargets: false });
    await expect(strict.create({ clientInternalId: client.id, url: `${base}/x`, eventTypes: ['user.updated'] })).rejects.toThrow();
    await expect(strict.create({ clientInternalId: client.id, url: 'https://169.254.169.254/latest', eventTypes: ['user.updated'] })).rejects.toThrow();

    // A row targeting loopback, delivered by a worker without the flag: dead-lettered at once, never sent.
    const { subscription } = await subscribe('/hooks/ssrf', ['user.updated']);
    const { jar } = await userWithGrant('ev-ssrf');
    await updateProfile(jar, 'Ssrf');
    const strictWorker = wireEvents({
      env: { ...h.env, WEBHOOK_ALLOW_PRIVATE_TARGETS: false },
      prisma: prisma(),
      audit: h.container.auditRepo,
      outboxPayloadKey: resolveKeyRing({ ringJson: h.env.OUTBOX_PAYLOAD_KEY_RING, currentSecret: h.env.OUTBOX_PAYLOAD_ENCRYPTION_KEY ?? h.env.ENCRYPTION_KEY }),
    }).worker;
    await strictWorker.runOnce();
    await strictWorker.runOnce();
    expect(forPath('/hooks/ssrf')).toHaveLength(0);
    const row = await prisma().outboxEvent.findFirst({ where: { kind: 'webhook', payload: { path: ['subscriptionId'], equals: subscription.id } } });
    expect(row!.status).toBe('dead_letter');
    expect(row!.last_error).toContain('refused');
  });
});

describe('back-channel logout delivery (§12.3)', () => {
  test('logout_token is POSTed form-encoded; the stored token is redacted after delivery; revocation never waits', async () => {
    const { userId, sid } = await userWithGrant('ev-bcl');
    // Revoking the session revokes the grant → back-channel logout enqueued.
    await h.container.sessionService.revoke(sid, 'user_revoked');
    expect((await prisma().oAuthGrant.findFirst({ where: { user_id: userId } }))!.revoked_at).not.toBeNull();
    await drain();

    const [d] = forPath('/backchannel');
    expect(d).toBeDefined();
    expect(d!.headers['content-type']).toBe('application/x-www-form-urlencoded');
    const token = new URLSearchParams(d!.body).get('logout_token')!;
    expect(decodeProtectedHeader(token).typ).toBe('logout+jwt');
    expect(decodeJwt(token)).toMatchObject({ sub: userId, sid, aud: client.clientId });

    const row = await prisma().outboxEvent.findFirst({ where: { kind: 'backchannel_logout', payload: { path: ['sid'], equals: sid } } });
    expect(row!.status).toBe('sent');
    expect((row!.payload as Record<string, unknown>)['logoutTokenEncrypted']).toBe('[REDACTED]');
    // session.revoked and grant.revoked were published too (audit trail).
    expect(await prisma().auditLog.count({ where: { user_id: userId, event_type: 'product_event_emitted', metadata: { path: ['type'], equals: 'grant.revoked' } } })).toBe(1);
  });
});
