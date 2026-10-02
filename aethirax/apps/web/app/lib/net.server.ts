/**
 * The end user's IP address, for the Interaction API's trusted header.
 *
 * X-Forwarded-For is honoured only when the direct peer is a trusted proxy;
 * the client is then the right-most address that is not itself a trusted
 * proxy (addresses further left are supplied by the client and can be forged).
 */
import { BlockList, isIP } from 'node:net';

export function trustedProxies(cidrs: string): BlockList {
  const list = new BlockList();
  for (const entry of cidrs.split(',').map((s) => s.trim()).filter(Boolean)) {
    const [address, bits] = entry.split('/');
    const family = isIP(address ?? '');
    if (!address || family === 0) throw new Error(`Invalid trusted proxy CIDR: ${entry}`);
    const prefix = bits === undefined ? (family === 4 ? 32 : 128) : Number(bits);
    list.addSubnet(address, prefix, family === 4 ? 'ipv4' : 'ipv6');
  }
  return list;
}

function normalise(ip: string): string {
  const trimmed = ip.trim().replace(/^\[|\]$/g, '');
  // IPv4-mapped IPv6 (::ffff:203.0.113.7) is the IPv4 address.
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(trimmed);
  return mapped ? mapped[1]! : trimmed;
}

function isTrusted(list: BlockList, ip: string): boolean {
  const family = isIP(ip);
  return family !== 0 && list.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

export function clientIp(peer: string | null, forwardedFor: string | null, proxies: BlockList): string {
  const direct = peer ? normalise(peer) : '';
  if (!direct || !isTrusted(proxies, direct) || !forwardedFor) return direct || 'unknown';
  const chain = forwardedFor.split(',').map(normalise).filter((ip) => isIP(ip) !== 0);
  for (let i = chain.length - 1; i >= 0; i--) {
    if (!isTrusted(proxies, chain[i]!)) return chain[i]!;
  }
  return chain[0] ?? direct;
}

/**
 * The request as the browser addressed it. A TLS-terminating proxy forwards
 * plain HTTP, but the app — and React Router's Origin check on actions, which
 * compares the Origin header with `request.url` — must see the public URL.
 */
export function asPublicRequest(request: Request, publicOrigin: string): Request {
  const url = new URL(request.url);
  return new Request(new URL(`${url.pathname}${url.search}`, publicOrigin), request);
}
