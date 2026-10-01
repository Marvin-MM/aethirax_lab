/**
 * gRPC server spans (§14.7): one span per unary call with the service and
 * method names and the resulting status code. Errors are priority spans.
 */
import type * as grpc from '@grpc/grpc-js';
import { SpanKind, SpanStatusCode } from '@opentelemetry/api';
import { markPriority, safeAttributes, tracer } from '../../../infrastructure/observability/telemetry.js';

type Unary = (call: grpc.ServerUnaryCall<unknown, unknown>, callback: grpc.sendUnaryData<unknown>) => unknown;

export function traceGrpcImplementation<T extends Record<string, Unary>>(service: string, implementation: T): T {
  const wrapped: Record<string, Unary> = {};
  for (const [method, handler] of Object.entries(implementation)) {
    wrapped[method] = (call, callback) => {
      const span = tracer().startSpan(`${service}/${method}`, {
        kind: SpanKind.SERVER,
        attributes: safeAttributes({ 'rpc.system': 'grpc', 'rpc.service': service, 'rpc.method': method }),
      });
      return handler(call, (err, value) => {
        const code = err ? (err as { code?: number }).code ?? 2 : 0;
        span.setAttribute('rpc.grpc.status_code', code);
        if (err) {
          span.setStatus({ code: SpanStatusCode.ERROR });
          markPriority(span);
        }
        span.end();
        callback(err, value);
      });
    };
  }
  return wrapped as T;
}
