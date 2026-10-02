/**
 * Outbound HTTP for webhooks and back-channel logout (§12.4).
 *
 * - HTTPS only (plain HTTP only when the development flag allows private
 *   targets).
 * - The host name is resolved at send time; EVERY resolved address is checked
 *   against the blocklist, and the connection is pinned to the vetted address
 *   through a custom `lookup` (no DNS-rebinding window between check and
 *   connect). TLS still verifies the certificate against the host name.
 * - Redirects are never followed (a 3xx is a failed delivery), short
 *   timeouts, and the response body is discarded unread.
 */
import http from 'node:http';
import https from 'node:https';
import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP, type LookupFunction } from 'node:net';
import { isBlockedAddress } from '../../domain/ip-ranges.js';
import { withSpan } from '../../../../infrastructure/observability/telemetry.js';

export class OutboundTargetBlockedError extends Error {
  constructor(reason: string) {
    super(`Outbound target refused: ${reason}`);
    this.name = 'OutboundTargetBlockedError';
  }
}

export interface OutboundResponse {
  status: number;
  durationMs: number;
}

export interface IOutboundHttpClient {
  post(url: string, body: string, headers: Record<string, string>): Promise<OutboundResponse>;
}

export class SafeHttpClient implements IOutboundHttpClient {
  constructor(
    private readonly options: {
      allowPrivateTargets: boolean;
      timeoutMs: number;
      /** Test seam: DNS resolution. */
      resolve?: (host: string) => Promise<{ address: string; family: number }[]>;
    },
  ) {}

  /** §14.7: one client span per delivery attempt (method and status only — never the URL or body). */
  post(rawUrl: string, body: string, headers: Record<string, string>): Promise<OutboundResponse> {
    return withSpan('outbound POST', { 'http.request.method': 'POST' }, async (span) => {
      const result = await this.send(rawUrl, body, headers);
      span.setAttribute('http.response.status_code', result.status);
      return result;
    });
  }

  private async send(rawUrl: string, body: string, headers: Record<string, string>): Promise<OutboundResponse> {
    const url = new URL(rawUrl);
    const secure = url.protocol === 'https:';
    if (!secure && !(this.options.allowPrivateTargets && url.protocol === 'http:')) throw new OutboundTargetBlockedError('https required');
    if (url.username || url.password) throw new OutboundTargetBlockedError('credentials in URL');

    const host = url.hostname.replace(/^\[|\]$/g, '');
    const addresses = isIP(host) ? [{ address: host, family: isIP(host) }] : await this.resolve(host);
    if (addresses.length === 0) throw new OutboundTargetBlockedError('host did not resolve');
    if (!this.options.allowPrivateTargets && addresses.some((a) => isBlockedAddress(a.address))) {
      throw new OutboundTargetBlockedError('resolves to a private or reserved address');
    }
    // Every address was vetted above; try them in resolver order (like any
    // client would, e.g. IPv6 then IPv4), each connection pinned to its
    // address. Only a failure to connect moves on to the next address: once
    // a request reached a receiver, it is not sent again from here.
    let lastError: unknown = null;
    for (const pinned of addresses) {
      try {
        return await this.sendTo(url, host, pinned, body, headers);
      } catch (err) {
        lastError = err;
        if (!isConnectError(err)) throw err;
      }
    }
    throw lastError;
  }

  private sendTo(url: URL, host: string, pinned: { address: string; family: number }, body: string, headers: Record<string, string>): Promise<OutboundResponse> {
    const secure = url.protocol === 'https:';
    const lookup: LookupFunction = (_hostname, options, callback) => {
      if ((options as { all?: boolean }).all) (callback as (e: null, a: { address: string; family: number }[]) => void)(null, [pinned]);
      else (callback as (e: null, a: string, f: number) => void)(null, pinned.address, pinned.family);
    };

    const started = Date.now();
    const transport = secure ? https : http;
    return new Promise<OutboundResponse>((resolve, reject) => {
      const req = transport.request({
        protocol: url.protocol,
        hostname: host,
        port: url.port || (secure ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: 'POST',
        headers: { ...headers, 'Content-Length': Buffer.byteLength(body).toString(), 'User-Agent': 'Aethirax-Webhooks/1.0' },
        lookup,
        timeout: this.options.timeoutMs,
        ...(secure && { servername: isIP(host) ? undefined : host }),
      }, (res) => {
        // Never read (or store) the body.
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode ?? 0, durationMs: Date.now() - started }));
        res.on('error', reject);
      });
      req.on('timeout', () => req.destroy(new Error(`timed out after ${this.options.timeoutMs} ms`)));
      req.on('error', reject);
      req.end(body);
    });
  }

  private async resolve(host: string): Promise<{ address: string; family: number }[]> {
    if (this.options.resolve) return this.options.resolve(host);
    try {
      return await dnsLookup(host, { all: true, verbatim: true });
    } catch {
      return [];
    }
  }
}

const CONNECT_ERRORS = new Set(['ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'EADDRNOTAVAIL']);

/** The connection itself failed (nothing was delivered): the next address may work. */
function isConnectError(err: unknown): boolean {
  const code = (err as { code?: unknown } | null)?.code;
  return typeof code === 'string' && CONNECT_ERRORS.has(code);
}
