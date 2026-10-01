/**
 * Security metrics (§14.7), exported over OTLP when
 * OTEL_EXPORTER_OTLP_ENDPOINT is set (no-op otherwise).
 *
 * Derived from the audit stream — every security-relevant action already
 * writes an audit event — through a decorator on the audit repository, so
 * no use case needs metric plumbing:
 *   aethirax.security.login_failures      {country, asn}   (coarse geography)
 *   aethirax.security.logins              {outcome}        (login velocity)
 *   aethirax.security.otp_sent            {purpose}        (OTP send bursts)
 *   aethirax.security.refresh_token_reuse
 *   aethirax.security.recovery_starts
 *   aethirax.security.reports             ("this wasn't me")
 *   aethirax.security.challenges_failed
 *   aethirax.security.critical_events     {event_type}
 *   aethirax.kill_switch.engaged          {key}            (observable gauge)
 *   aethirax.legacy.calls                 {surface, name, caller}
 * Attributes never carry user identifiers, addresses or IPs.
 */
import { metrics, type Counter } from '@opentelemetry/api';
import { MeterProvider, PeriodicExportingMetricReader, type MetricReader } from '@opentelemetry/sdk-metrics';
import { OTLPMetricExporter } from '@opentelemetry/exporter-metrics-otlp-http';
import { resourceFromAttributes } from '@opentelemetry/resources';
import maxmind, { type AsnResponse, type Reader } from 'maxmind';
import type { AuditLog } from '../../domain/entities/index.js';
import type { CreateAuditLogInput, IAuditLogRepository } from '../../ports/outbound/index.js';
import { AuditEventType } from '../../shared/types/index.js';
import { logger } from '../logger.js';

function meter() {
  return metrics.getMeter('aethirax-security');
}

let counters: Record<string, Counter> | null = null;
function c(): Record<string, Counter> {
  if (counters) return counters;
  const m = meter();
  counters = {
    loginFailures: m.createCounter('aethirax.security.login_failures', { description: 'Failed sign-ins by coarse geography' }),
    logins: m.createCounter('aethirax.security.logins', { description: 'Sign-in attempts (velocity)' }),
    otpSent: m.createCounter('aethirax.security.otp_sent', { description: 'One-time codes sent by e-mail' }),
    refreshReuse: m.createCounter('aethirax.security.refresh_token_reuse', { description: 'Refresh token reuse detections' }),
    recoveryStarts: m.createCounter('aethirax.security.recovery_starts', { description: 'Path B recovery starts' }),
    reports: m.createCounter('aethirax.security.reports', { description: "\"This wasn't me\" lockdowns" }),
    challengesFailed: m.createCounter('aethirax.security.challenges_failed', { description: 'Failed bot challenges' }),
    critical: m.createCounter('aethirax.security.critical_events', { description: 'Critical audit events' }),
    legacy: m.createCounter('aethirax.legacy.calls', { description: 'Calls to deprecated legacy surfaces' }),
  };
  return counters;
}

export function countLegacyCall(surface: string, name: string, caller: string | null): void {
  c().legacy!.add(1, { surface, name, caller: caller ?? 'unknown' });
}

export interface GeoClassifier {
  country(ip: string): string | null;
  asn(ip: string): string | null;
}

export class MaxmindGeoClassifier implements GeoClassifier {
  constructor(
    private readonly countryLookup: (ip: string) => string | null,
    private readonly asnReader: Reader<AsnResponse> | null,
  ) {}

  static async create(countryLookup: (ip: string) => string | null, asnDbPath: string | undefined): Promise<MaxmindGeoClassifier> {
    return new MaxmindGeoClassifier(countryLookup, asnDbPath ? await maxmind.open<AsnResponse>(asnDbPath) : null);
  }

  country(ip: string): string | null {
    return this.countryLookup(ip);
  }

  asn(ip: string): string | null {
    if (!this.asnReader || !maxmind.validate(ip)) return null;
    const hit = this.asnReader.get(ip);
    return hit?.autonomous_system_number ? `AS${hit.autonomous_system_number}` : null;
  }
}

/** Counts security metrics from audit events (decorator). */
export class MetricsAuditLogRepository implements IAuditLogRepository {
  constructor(private readonly inner: IAuditLogRepository, private readonly geo: GeoClassifier | null) {}

  async create(input: CreateAuditLogInput): Promise<AuditLog> {
    const result = await this.inner.create(input);
    try {
      this.record(input);
    } catch {
      // Metrics never break the audited action.
    }
    return result;
  }

  findByUserId(userId: string, limit?: number): Promise<AuditLog[]> {
    return this.inner.findByUserId(userId, limit);
  }

  listRecent(...args: Parameters<IAuditLogRepository['listRecent']>): ReturnType<IAuditLogRepository['listRecent']> {
    return this.inner.listRecent(...args);
  }

  private record(input: CreateAuditLogInput): void {
    const counters = c();
    const metadata = (input.metadata ?? {}) as Record<string, unknown>;
    switch (input.eventType) {
      case AuditEventType.LOGIN_FAILURE:
        counters.logins!.add(1, { outcome: 'failure' });
        counters.loginFailures!.add(1, {
          country: this.geo?.country(input.ipAddress) ?? 'unknown',
          asn: this.geo?.asn(input.ipAddress) ?? 'unknown',
        });
        break;
      case AuditEventType.LOGIN_SUCCESS:
        counters.logins!.add(1, { outcome: 'success' });
        break;
      case AuditEventType.EMAIL_VERIFICATION_SENT:
        counters.otpSent!.add(1, { purpose: typeof metadata['purpose'] === 'string' ? metadata['purpose'] : 'email_verification' });
        break;
      case AuditEventType.PASSWORD_RESET_REQUESTED:
        counters.otpSent!.add(1, { purpose: 'password_reset' });
        break;
      case AuditEventType.REFRESH_TOKEN_REUSE:
        counters.refreshReuse!.add(1);
        break;
      case AuditEventType.RECOVERY_REQUEST_STARTED:
        if (metadata['requestId']) counters.recoveryStarts!.add(1, { channel: String(metadata['channel'] ?? 'unknown') });
        break;
      case AuditEventType.SECURITY_LOCKDOWN:
        if (metadata['cause'] === 'security_report') counters.reports!.add(1);
        break;
      case AuditEventType.CHALLENGE_FAILED:
        counters.challengesFailed!.add(1);
        break;
    }
    if (input.severity === 'critical') {
      counters.critical!.add(1, { event_type: input.eventType });
      // Log-based alerting (docs/alerts.md): event type and audit id only — never the metadata.
      logger.error({ alert: 'critical', eventType: input.eventType, auditId: input.id, actorType: input.actorType ?? 'user' }, '[Security] critical audit event');
    }
  }
}

/** Installs the global meter provider (no-op without an endpoint). */
export function initMetrics(config: {
  serviceName: string;
  serviceVersion: string;
  endpoint: string | null;
  killSwitchStates?: () => Promise<{ key: string; engaged: boolean }[]>;
  reader?: MetricReader;
}): () => Promise<void> {
  const reader = config.reader ?? (config.endpoint
    ? new PeriodicExportingMetricReader({ exporter: new OTLPMetricExporter({ url: `${config.endpoint.replace(/\/$/, '')}/v1/metrics` }), exportIntervalMillis: 60_000 })
    : null);
  if (!reader) return async () => undefined;
  const provider = new MeterProvider({
    resource: resourceFromAttributes({ 'service.name': config.serviceName, 'service.version': config.serviceVersion }),
    readers: [reader],
  });
  metrics.setGlobalMeterProvider(provider);
  counters = null; // re-create on the real provider
  if (config.killSwitchStates) {
    const states = config.killSwitchStates;
    meter().createObservableGauge('aethirax.kill_switch.engaged', { description: '1 while a kill switch is engaged' })
      .addCallback(async (result) => {
        for (const s of await states().catch(() => [])) result.observe(s.engaged ? 1 : 0, { key: s.key });
      });
  }
  return async () => {
    await provider.shutdown();
  };
}
