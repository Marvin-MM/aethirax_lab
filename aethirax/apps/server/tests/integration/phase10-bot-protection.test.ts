/**
 * Phase 10 — adaptive bot protection (§14.1): challenges only on risk
 * signals, Turnstile verification with a circuit breaker, and a stricter
 * limit (never fail open) when Turnstile is unavailable.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'bun:test';
import type { InteractionResponse } from '@aethirax/contracts';
import { startHarness, CookieJar, STRONG_PASSWORD, type Harness } from '../regression/harness.js';
import { RedisCacheStore } from '../../src/adapters/outbound/cache/redis-cache.js';
import { BotProtectionService } from '../../src/contexts/platform/application/bot-protection.service.js';
import { TurnstileVerifier } from '../../src/contexts/platform/adapters/turnstile-verifier.js';
import type { ChallengeResult } from '../../src/contexts/platform/ports/bot-protection.port.js';

let h: Harness;
const actor = { id: null, ipAddress: '127.0.0.1', userAgent: 'bot-test' };

beforeAll(async () => {
  h = await startHarness();
});

afterEach(async () => {
  await h.container.killSwitches.set('elevated_threat', false, 'cleanup', actor);
});

afterAll(async () => {
  await h.close();
});

function service(verify: ((token: string) => ChallengeResult) | null, overrides: Partial<{ ip: number; account: number; velocity: number; fallback: number }> = {}) {
  return new BotProtectionService({
    verifier: verify ? { verify: async (token) => verify(token) } : null,
    cache: new RedisCacheStore(h.redis),
    rateLimiter: h.container.rateLimiter,
    features: h.container.killSwitches,
    audit: h.container.auditRepo,
    config: { ipFailureThreshold: overrides.ip ?? 3, accountFailureThreshold: overrides.account ?? 2, velocityThreshold: overrides.velocity ?? 50, fallbackMax: overrides.fallback ?? 2 },
  });
}

const ip = () => `198.18.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
const errorCode = async (p: Promise<unknown>) => p.then(() => 'ok', (e: { code?: string }) => e.code ?? 'error');

describe('risk-triggered challenges (§14.1)', () => {
  test('no challenge below the thresholds; IP failures trigger it; a passing token lets the request through', async () => {
    const bot = service((token) => (token === 'good' ? 'pass' : 'fail'));
    const addr = ip();
    expect(await errorCode(bot.guard('login', { ip: addr, account: 'a@example.test' }))).toBe('ok');
    for (let i = 0; i < 3; i++) await bot.recordFailure('login', addr);
    expect(await bot.challengeRequired('login', addr)).toBe(true);
    expect(await errorCode(bot.guard('login', { ip: addr }))).toBe('CHALLENGE_REQUIRED');
    expect(await errorCode(bot.guard('login', { ip: addr, token: 'bad' }))).toBe('CHALLENGE_FAILED');
    expect(await errorCode(bot.guard('login', { ip: addr, token: 'good' }))).toBe('ok');
  });

  test('account failures trigger it for that account from any IP', async () => {
    const bot = service(() => 'pass');
    const account = `victim-${crypto.randomUUID()}@example.test`;
    for (let i = 0; i < 2; i++) await bot.recordFailure('login', ip(), account);
    expect(await bot.challengeRequired('login', ip(), account)).toBe(true);
    expect(await bot.challengeRequired('login', ip(), 'other@example.test')).toBe(false);
  });

  test('velocity and the global elevated-threat switch trigger it', async () => {
    const bot = service(() => 'pass', { velocity: 3 });
    const addr = ip();
    for (let i = 0; i < 3; i++) expect(await errorCode(bot.guard('signup', { ip: addr }))).toBe('ok');
    expect(await errorCode(bot.guard('signup', { ip: addr }))).toBe('CHALLENGE_REQUIRED');
    await h.container.killSwitches.set('elevated_threat', true, 'drill', actor);
    expect(await bot.challengeRequired('otp_resend', ip())).toBe(true);
  });

  test('never fails open: Turnstile unavailable (or not configured) → stricter limit', async () => {
    for (const bot of [service(() => 'unavailable'), service(null)]) {
      const addr = ip();
      for (let i = 0; i < 3; i++) await bot.recordFailure('login', addr);
      expect(await errorCode(bot.guard('login', { ip: addr, token: 'anything' }))).toBe('ok');
      expect(await errorCode(bot.guard('login', { ip: addr, token: 'anything' }))).toBe('ok');
      expect(await errorCode(bot.guard('login', { ip: addr, token: 'anything' }))).toBe('RATE_LIMIT_EXCEEDED');
    }
  });
});

describe('Turnstile siteverify client', () => {
  test('pass / fail / unavailable, and the circuit opens on repeated failures', async () => {
    let mode: 'pass' | 'fail' | 'error' = 'pass';
    let calls = 0;
    const fakeFetch = (async () => {
      calls++;
      if (mode === 'error') throw new Error('network down');
      return new Response(JSON.stringify({ success: mode === 'pass' }), { status: 200 });
    }) as unknown as typeof fetch;
    const verifier = new TurnstileVerifier({ secretKey: 'test-secret-key', fetchImpl: fakeFetch, timeoutMs: 500 });
    expect(await verifier.verify('t', '1.2.3.4')).toBe('pass');
    mode = 'fail';
    expect(await verifier.verify('t', '1.2.3.4')).toBe('fail');
    mode = 'error';
    for (let i = 0; i < 10; i++) expect(await verifier.verify('t', '1.2.3.4')).toBe('unavailable');
    const before = calls;
    expect(await verifier.verify('t', '1.2.3.4')).toBe('unavailable');
    expect(calls).toBe(before); // circuit open: siteverify not called
    expect(await verifier.verify('', '1.2.3.4')).toBe('fail');
  });
});

describe('hosted sign-in under elevated threat', () => {
  test('the login step asks for Turnstile; without Turnstile configured the stricter limit applies', async () => {
    const { email } = await h.createVerifiedUser('bot-hosted');
    await h.container.killSwitches.set('elevated_threat', true, 'drill', actor);
    const clientIp = ip();
    const jar = new CookieJar();
    const ix = (await h.internal('POST', '/internal/interaction/v1/interactions', { jar, body: {}, clientIp })).body as InteractionResponse;
    expect(ix.step.type === 'show_login' && ix.step.turnstile_required).toBe(true);
    const attempt = () => h.internal('POST', `/internal/interaction/v1/interactions/${ix.interaction_id}/login/password`, {
      jar, clientIp, body: { csrf_token: ix.csrf_token, email, password: `${STRONG_PASSWORD}-wrong` },
    });
    const statuses: number[] = [];
    for (let i = 0; i < h.env.BOT_FALLBACK_MAX + 1; i++) statuses.push((await attempt()).status);
    expect(statuses.slice(0, h.env.BOT_FALLBACK_MAX).every((s) => s === 401)).toBe(true);
    expect(statuses[h.env.BOT_FALLBACK_MAX]).toBe(429);
  });
});
