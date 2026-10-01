/**
 * OpenTelemetry tracing (§14.7), manual instrumentation (Bun has no
 * require-hook auto-instrumentation): HTTP (Elysia plugin), gRPC (service
 * wrapper), PostgreSQL (pg connection wrapper), Redis (the breaker proxy
 * every Redis adapter goes through) and the outbox workers.
 *
 * Sampling: every span of a trace-id-ratio sample is kept; outside the
 * sample, spans flagged as priority (auth failures, step-ups, token errors,
 * recovery flows) or ending in error are ALWAYS kept.
 *
 * No PII or secrets in span attributes: only allowlisted keys are recorded
 * (route templates, status codes, operation names), and a processor strips
 * anything else before export as a second line of defence.
 *
 * Without OTEL_EXPORTER_OTLP_ENDPOINT the global no-op provider stays in
 * place and all of this costs next to nothing.
 */
import { context, SpanStatusCode, trace, type Attributes, type Span } from '@opentelemetry/api';
import { BasicTracerProvider, BatchSpanProcessor, type ReadableSpan, type SpanExporter, type SpanProcessor } from '@opentelemetry/sdk-trace-base';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import type { Context } from '@opentelemetry/api';

export const PRIORITY_ATTRIBUTE = 'aethirax.priority';

/** The only attribute keys ever exported. */
export const SAFE_ATTRIBUTE_KEYS: ReadonlySet<string> = new Set([
  'http.request.method', 'http.route', 'http.response.status_code',
  'rpc.system', 'rpc.service', 'rpc.method', 'rpc.grpc.status_code',
  'db.system', 'db.operation', 'db.redis.adapter',
  'outbox.kind', 'outbox.batch_size',
  'aethirax.error_code', 'aethirax.flow', PRIORITY_ATTRIBUTE,
]);

export function safeAttributes(attributes: Attributes): Attributes {
  const out: Attributes = {};
  for (const [key, value] of Object.entries(attributes)) {
    if (SAFE_ATTRIBUTE_KEYS.has(key) && value !== undefined) out[key] = value;
  }
  return out;
}

export function tracer() {
  return trace.getTracer('aethirax-server');
}

/** Marks a span so it is exported regardless of the sampling ratio. */
export function markPriority(span: Span | undefined = trace.getActiveSpan()): void {
  span?.setAttribute(PRIORITY_ATTRIBUTE, true);
}

/** Runs `fn` inside a span with allowlisted attributes; errors mark the span. */
export async function withSpan<T>(name: string, attributes: Attributes, fn: (span: Span) => Promise<T>, options: { priority?: boolean } = {}): Promise<T> {
  return tracer().startActiveSpan(name, { attributes: safeAttributes(attributes) }, async (span) => {
    if (options.priority) markPriority(span);
    try {
      return await fn(span);
    } catch (err) {
      span.setStatus({ code: SpanStatusCode.ERROR });
      const code = (err as { code?: unknown }).code;
      if (typeof code === 'string' || typeof code === 'number') span.setAttribute('aethirax.error_code', String(code));
      throw err;
    } finally {
      span.end();
    }
  });
}

/**
 * Keeps sampled traces whole (ratio decided by trace id, so every span of a
 * trace agrees), plus priority and error spans from any trace; strips
 * non-allowlisted attributes before export.
 */
export class PrioritySamplingProcessor implements SpanProcessor {
  constructor(private readonly inner: SpanProcessor, private readonly ratio: number) {}

  onStart(span: Span & ReadableSpan, parentContext: Context): void {
    this.inner.onStart(span as never, parentContext);
  }

  onEnd(span: ReadableSpan): void {
    const attrs = span.attributes as Record<string, unknown>;
    for (const key of Object.keys(attrs)) if (!SAFE_ATTRIBUTE_KEYS.has(key)) delete attrs[key];
    const sampled = traceIdRatio(span.spanContext().traceId) < this.ratio;
    if (sampled || attrs[PRIORITY_ATTRIBUTE] === true || span.status.code === SpanStatusCode.ERROR) this.inner.onEnd(span);
  }

  forceFlush(): Promise<void> {
    return this.inner.forceFlush();
  }

  shutdown(): Promise<void> {
    return this.inner.shutdown();
  }
}

function traceIdRatio(traceId: string): number {
  return parseInt(traceId.slice(-8), 16) / 0xffffffff;
}

export interface TelemetryConfig {
  serviceName: string;
  serviceVersion: string;
  endpoint: string | null;
  sampleRatio: number;
  /** Test seam: exporter override. */
  exporter?: SpanExporter;
  spanProcessorFactory?: (exporter: SpanExporter) => SpanProcessor;
}

let provider: BasicTracerProvider | null = null;

/** Installs the global tracer provider. Returns a shutdown function. */
export function initTracing(config: TelemetryConfig): () => Promise<void> {
  const exporter = config.exporter ?? (config.endpoint ? new OTLPTraceExporter({ url: `${config.endpoint.replace(/\/$/, '')}/v1/traces` }) : null);
  if (!exporter) return async () => undefined;
  const inner = config.spanProcessorFactory ? config.spanProcessorFactory(exporter) : new BatchSpanProcessor(exporter);
  provider = new BasicTracerProvider({
    resource: resourceFromAttributes({ 'service.name': config.serviceName, 'service.version': config.serviceVersion }),
    spanProcessors: [new PrioritySamplingProcessor(inner, config.sampleRatio)],
  });
  trace.setGlobalTracerProvider(provider);
  return async () => {
    await provider?.shutdown();
    provider = null;
  };
}

/** Runs `fn` with `span` as the active span (for callback-style code). */
export function inSpanContext<T>(span: Span, fn: () => T): T {
  return context.with(trace.setSpan(context.active(), span), fn);
}
