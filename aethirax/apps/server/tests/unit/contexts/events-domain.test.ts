import { describe, expect, test } from 'bun:test';
import { nextRetryDelayMs, signWebhook, verifyWebhookSignature } from '../../../src/contexts/events/domain/webhook.js';
import { isBlockedAddress, validateOutboundUrl } from '../../../src/contexts/events/domain/ip-ranges.js';
import { OutboundTargetBlockedError, SafeHttpClient } from '../../../src/contexts/events/adapters/http/safe-http-client.js';

describe('webhook signatures (§12.2)', () => {
  const secret = { kid: 'whk_1', value: 'whsec_test_secret' };
  const body = JSON.stringify({ event_id: 'e1', type: 'user.updated' });

  test('round trip', () => {
    const header = signWebhook(body, secret, 1_700_000_000);
    expect(header).toMatch(/^t=1700000000,kid=whk_1,v1=[0-9a-f]{64}$/);
    expect(verifyWebhookSignature(header, body, { whk_1: secret.value }, 1_700_000_100)).toEqual({ ok: true, kid: 'whk_1' });
  });

  test('tampered body, unknown kid, stale timestamp and garbage are rejected', () => {
    const header = signWebhook(body, secret, 1_700_000_000);
    expect(verifyWebhookSignature(header, `${body} `, { whk_1: secret.value }, 1_700_000_000)).toEqual({ ok: false, reason: 'mismatch' });
    expect(verifyWebhookSignature(header, body, { other: secret.value }, 1_700_000_000)).toEqual({ ok: false, reason: 'unknown_kid' });
    expect(verifyWebhookSignature(header, body, { whk_1: secret.value }, 1_700_000_000 + 301)).toEqual({ ok: false, reason: 'expired' });
    expect(verifyWebhookSignature('nonsense', body, { whk_1: secret.value })).toEqual({ ok: false, reason: 'malformed' });
    expect(verifyWebhookSignature(null, body, { whk_1: secret.value })).toEqual({ ok: false, reason: 'malformed' });
  });

  test('during a rotation both secrets verify', () => {
    const next = { kid: 'whk_2', value: 'whsec_next' };
    const ring = { whk_1: secret.value, whk_2: next.value };
    expect(verifyWebhookSignature(signWebhook(body, secret), body, ring).ok).toBe(true);
    expect(verifyWebhookSignature(signWebhook(body, next), body, ring).ok).toBe(true);
  });

  test('backoff grows and is capped', () => {
    expect(nextRetryDelayMs(1)).toBe(30_000);
    expect(nextRetryDelayMs(2)).toBe(60_000);
    expect(nextRetryDelayMs(20)).toBe(3_600_000);
  });
});

describe('SSRF address policy (§12.4)', () => {
  test.each([
    '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1',
    '0.0.0.0', '224.0.0.1', '255.255.255.255', '198.18.0.1',
    '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', '::ffff:10.0.0.1', '::ffff:127.0.0.1', '64:ff9b::a00:1',
    'not-an-ip',
  ])('%s is blocked', (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });

  test.each(['8.8.8.8', '1.1.1.1', '172.32.0.1', '2606:4700:4700::1111', '::ffff:8.8.8.8'])('%s is allowed', (ip) => {
    expect(isBlockedAddress(ip)).toBe(false);
  });

  test('registration-time URL policy', () => {
    expect(validateOutboundUrl('https://hooks.example.com/aethirax', { allowPrivate: false })).toBeNull();
    expect(validateOutboundUrl('http://hooks.example.com/x', { allowPrivate: false })).toContain('https');
    expect(validateOutboundUrl('https://user:pw@hooks.example.com/x', { allowPrivate: false })).toContain('credentials');
    expect(validateOutboundUrl('https://10.0.0.1/x', { allowPrivate: false })).toContain('private');
    expect(validateOutboundUrl('https://[::1]/x', { allowPrivate: false })).toContain('private');
    expect(validateOutboundUrl('https://metadata.internal/x', { allowPrivate: false })).toContain('internal');
    expect(validateOutboundUrl('http://127.0.0.1:8080/x', { allowPrivate: true })).toBeNull();
  });

  test('send-time resolution refuses names that resolve to private addresses (rebinding-safe)', async () => {
    const client = new SafeHttpClient({ allowPrivateTargets: false, timeoutMs: 1000, resolve: async () => [{ address: '8.8.8.8', family: 4 }, { address: '10.0.0.5', family: 4 }] });
    await expect(client.post('https://rebind.example.com/hook', '{}', {})).rejects.toBeInstanceOf(OutboundTargetBlockedError);
    const plain = new SafeHttpClient({ allowPrivateTargets: false, timeoutMs: 1000 });
    await expect(plain.post('http://example.com/hook', '{}', {})).rejects.toBeInstanceOf(OutboundTargetBlockedError);
  });
});
