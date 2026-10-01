/**
 * Usage metering for deprecated legacy surfaces (decision D12): every legacy
 * HTTP route and legacy gRPC method records a count per route/method and per
 * caller, so deprecation can be scheduled from data. Exposed on
 * /health/status and exported as OpenTelemetry metrics (Phase 10).
 */
import { countLegacyCall } from './security-metrics.js';

const counters = new Map<string, number>();

export function recordLegacyUsage(surface: 'http' | 'grpc', name: string, caller: string | null = null): void {
  const key = `${surface}:${name}:${caller ?? '-'}`;
  counters.set(key, (counters.get(key) ?? 0) + 1);
  countLegacyCall(surface, name, caller);
}

export function getLegacyUsage(): Array<{ surface: string; name: string; caller: string | null; count: number }> {
  return [...counters].map(([key, count]) => {
    const [surface, name, caller] = key.split(':') as [string, string, string];
    return { surface, name, caller: caller === '-' ? null : caller, count };
  });
}
