/**
 * HTTP server spans (§14.7). Span names and attributes use the matched
 * route TEMPLATE (never the concrete path, query string, headers or body).
 * Auth failures, token errors, step-ups and recovery flows are priority
 * spans (always exported).
 */
import Elysia from 'elysia';
import { SpanKind, SpanStatusCode, type Span } from '@opentelemetry/api';
import { markPriority, safeAttributes, tracer } from '../../../../infrastructure/observability/telemetry.js';

const ALWAYS_SAMPLED = /(step-up|recovery|security\/report|email-revert)/;
const AUTH_SURFACE = /^\/(oauth\/|api\/v1\/auth\/|api\/account\/|api\/admin\/|internal\/interaction\/)/;

const spans = new WeakMap<Request, { span: Span; status?: number }>();

export function createTracingPlugin() {
  return new Elysia({ name: 'tracing' })
    .onRequest(({ request }) => {
      const span = tracer().startSpan(`HTTP ${request.method}`, {
        kind: SpanKind.SERVER,
        attributes: safeAttributes({ 'http.request.method': request.method }),
      });
      spans.set(request, { span });
    })
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    .onAfterHandle({ as: 'global' }, (ctx: any) => {
      const entry = spans.get(ctx.request as Request);
      if (entry && ctx.response instanceof Response) entry.status = ctx.response.status;
    })
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    .onError({ as: 'global' }, (ctx: any) => {
      const entry = spans.get(ctx.request as Request);
      if (!entry) return;
      entry.span.setStatus({ code: SpanStatusCode.ERROR });
      const code = (ctx.error as { code?: unknown })?.code;
      if (typeof code === 'string') entry.span.setAttribute('aethirax.error_code', code);
    })
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    .onAfterResponse({ as: 'global' }, (ctx: any) => {
      const request = ctx.request as Request;
      const entry = spans.get(request);
      if (!entry) return;
      spans.delete(request);
      const route = typeof ctx.route === 'string' ? ctx.route : null;
      const status = entry.status ?? (typeof ctx.set?.status === 'number' ? ctx.set.status : 200);
      const path = new URL(request.url).pathname;
      if (route) {
        entry.span.updateName(`${request.method} ${route}`);
        entry.span.setAttribute('http.route', route);
      }
      entry.span.setAttribute('http.response.status_code', status);
      if (status >= 500) entry.span.setStatus({ code: SpanStatusCode.ERROR });
      if (ALWAYS_SAMPLED.test(path) || (status >= 400 && AUTH_SURFACE.test(path))) markPriority(entry.span);
      entry.span.end();
    });
}
