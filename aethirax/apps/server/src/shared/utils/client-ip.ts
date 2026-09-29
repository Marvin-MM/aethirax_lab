/**
 * Priority 15: trust-proxy client IP resolution.
 *
 * Every route previously read `X-Forwarded-For` directly and trusted it
 * unconditionally — any client can set that header to an arbitrary value,
 * which lets an attacker bypass per-IP rate limiting and forge the IP
 * recorded in audit logs / OTP rows. The header is now only honored when
 * the actual TCP peer (resolved via Bun's `server.requestIP()`, which the
 * client cannot spoof) is itself a configured trusted proxy — i.e. our own
 * ingress/load balancer, not the public internet.
 */
import { BlockList, isIP } from 'node:net';
type AnyServer = { requestIP(request: Request): { address: string } | null };

function buildBlockList(cidrs: string[]): BlockList | null {
  if (cidrs.length === 0) return null;
  const blockList = new BlockList();
  for (const cidr of cidrs) {
    const [address, prefixStr] = cidr.split('/');
    if (!address) continue;
    const family = isIP(address) === 6 ? 'ipv6' : 'ipv4';
    const maxPrefix = family === 'ipv6' ? 128 : 32;
    const prefix = prefixStr ? Number(prefixStr) : maxPrefix;
    blockList.addSubnet(address, prefix, family);
  }
  return blockList;
}

/** Builds a reusable trusted-proxy checker from comma-separated CIDR config. */
export function createTrustedProxyChecker(trustedProxyCidrs: string[]): (ip: string) => boolean {
  const blockList = buildBlockList(trustedProxyCidrs);
  if (!blockList) return () => false;

  return (ip: string): boolean => {
    const family = isIP(ip) === 6 ? 'ipv6' : isIP(ip) === 4 ? 'ipv4' : null;
    if (!family) return false;
    return blockList.check(ip, family);
  };
}

/**
 * Resolves the client IP for a request. The socket peer address (never
 * spoofable) is the default and only source of truth. It is overridden by
 * the leftmost `X-Forwarded-For` entry only when that socket peer is
 * itself on the trusted-proxy allowlist — i.e. we only trust the header
 * when it's our own infrastructure handing it to us.
 */
export function resolveClientIp(params: {
  request: Request;
  server: AnyServer | null;
  isTrustedProxy: (ip: string) => boolean;
}): string {
  const { request, server, isTrustedProxy } = params;
  const socketIp = server?.requestIP(request)?.address ?? null;

  if (socketIp && isTrustedProxy(socketIp)) {
    const forwardedFor = request.headers.get('x-forwarded-for');
    if (forwardedFor) {
      const leftmost = forwardedFor.split(',')[0]?.trim();
      if (leftmost) return leftmost;
    }
  }

  return socketIp ?? 'unknown';
}
