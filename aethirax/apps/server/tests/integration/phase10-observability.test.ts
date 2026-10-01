/**
 * Phase 10 — observability (§14.7): sampling keeps priority and error spans,
 * no PII or secrets in span attributes, route-template span names, and
 * security metrics derived from the audit stream.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { metrics, trace } from '@opentelemetry/api';
import { InMemorySpanExporter, SimpleSpanProcessor, type ReadableSpan } from '@opentelemetry/sdk-trace-base';
import { AggregationTemporality, InMemoryMetricExporter, PeriodicExportingMetricReader } from '@opentelemetry/sdk-metrics';
import { startHarness, STRONG_PASSWORD, type Harness } from '../regression/harness.js';
import { initTracing, PrioritySamplingProcessor, safeAttributes, withSpan } from '../../src/infrastructure/observability/telemetry.js';
import { initMetrics, MetricsAuditLogRepository } from '../../src/infrastructure/observability/security-metrics.js';
import type { IAuditLogRepository } from '../../src/ports/outbound/index.js';

let h: Harness;
const exporter = new InMemorySpanExporter();
let stopTracing: () => Promise<void>;

beforeAll(async () => {
  // Ratio 0: only priority and error spans survive.
  stopTracing = initTracing({ serviceName: 'test', serviceVersion: '0', endpoint: null, sampleRatio: 0, exporter, spanProcessorFactory: (e) => new SimpleSpanProcessor(e) });
  h = await startHarness();
});

afterAll(async () => {
  await h.close();
  await stopTracing();
  trace.disable();
  metrics.disable();
});

const spans = (): ReadableSpan[] => exporter.getFinishedSpans();

describe('tracing (§14.7)', () => {
  test('only allowlisted attributes are ever recorded', () => {
    expect(safeAttributes({ 'http.route': '/x', 'user.email': 'a@b.c', 'enduser.id': 'u1', 'http.request.method': 'GET' }))
      .toEqual({ 'http.route': '/x', 'http.request.method': 'GET' });
  });

  test('sampling: priority and error spans are always kept, the rest follow the ratio', async () => {
    exporter.reset();
    await withSpan('ordinary', {}, async () => undefined);
    await withSpan('important', {}, async () => undefined, { priority: true });
    await withSpan('failing', {}, async () => { throw new Error('boom'); }).catch(() => undefined);
    expect(spans().map((s) => s.name).sort()).toEqual(['failing', 'important']);

    const inner = new InMemorySpanExporter();
    const processor = new PrioritySamplingProcessor(new SimpleSpanProcessor(inner), 1);
    const span = { attributes: { 'http.route': '/a', 'user.email': 'leak@example.test' } as Record<string, unknown>, spanContext: () => ({ traceId: 'f'.repeat(32) }), status: { code: 0 } };
    processor.onEnd(span as never);
    expect(span.attributes).toEqual({ 'http.route': '/a' });
  });

  test('a failed sign-in is traced (priority) with the route template and no PII', async () => {
    exporter.reset();
    const { email } = await h.createVerifiedUser('otel-login');
    const res = await h.http('POST', '/api/v1/auth/login', { jar: await h.newBrowser(), body: { email, password: `${STRONG_PASSWORD}-wrong` } });
    expect(res.status).toBe(401);
    await Bun.sleep(50);
    const login = spans().find((s) => s.name === 'POST /api/v1/auth/login');
    expect(login).toBeDefined();
    expect(login!.attributes).toMatchObject({ 'http.route': '/api/v1/auth/login', 'http.response.status_code': 401, 'aethirax.priority': true });
    const dump = JSON.stringify(spans().map((s) => ({ name: s.name, attributes: s.attributes })));
    expect(dump).not.toContain(email);
    expect(dump).not.toContain(STRONG_PASSWORD);
    expect(dump).not.toMatch(/\d+\.\d+\.\d+\.\d+/);
  });

  test('database and Redis spans name only the operation', async () => {
    exporter.reset();
    await withSpan('db-probe', {}, async () => {
      await h.container.userRepo.findByEmail('nobody@example.test');
      await h.container.killSwitches.isEngaged('signup');
    }, { priority: true });
    // Children are kept only when sampled or flagged; flag the whole probe by failing it.
    await withSpan('db-probe-fail', {}, async () => {
      await h.container.userRepo.findByEmail('nobody@example.test');
      throw new Error('force export');
    }).catch(() => undefined);
    for (const s of spans()) {
      expect(JSON.stringify(s.attributes)).not.toContain('nobody@example.test');
    }
  });
});

describe('security metrics (§14.7)', () => {
  test('audit events drive the counters, without user identifiers', async () => {
    const metricExporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
    const reader = new PeriodicExportingMetricReader({ exporter: metricExporter, exportIntervalMillis: 3_600_000 });
    const stop = initMetrics({ serviceName: 'test', serviceVersion: '0', endpoint: null, reader, killSwitchStates: async () => [{ key: 'signup', engaged: true }] });
    const inner: IAuditLogRepository = { create: async (i) => i as never, findByUserId: async () => [], listRecent: async () => ({ items: [], total: 0 }) };
    const repo = new MetricsAuditLogRepository(inner, { country: () => 'UG', asn: () => 'AS12345' });
    await repo.create({ id: crypto.randomUUID(), userId: 'u1', eventType: 'login_failure' as never, ipAddress: '41.0.0.1', userAgent: 'x' });
    await repo.create({ id: crypto.randomUUID(), userId: 'u1', eventType: 'security.refresh_token_reuse' as never, ipAddress: 'oidc', userAgent: 'x', severity: 'critical' });
    await reader.forceFlush();
    const exported = metricExporter.getMetrics().flatMap((rm) => rm.scopeMetrics.flatMap((sm) => sm.metrics));
    const byName = (name: string) => exported.find((m) => m.descriptor.name === name);
    expect(byName('aethirax.security.login_failures')?.dataPoints[0]?.attributes).toEqual({ country: 'UG', asn: 'AS12345' });
    expect(byName('aethirax.security.refresh_token_reuse')?.dataPoints[0]?.value).toBe(1);
    expect(byName('aethirax.security.critical_events')?.dataPoints[0]?.attributes).toEqual({ event_type: 'security.refresh_token_reuse' });
    expect(byName('aethirax.kill_switch.engaged')?.dataPoints[0]).toMatchObject({ value: 1, attributes: { key: 'signup' } });
    expect(JSON.stringify(exported)).not.toContain('u1');
    await stop();
  });
});
