/**
 * SSRF guard address policy (§12.4): targets that resolve to private,
 * loopback, link-local, CGNAT, multicast, reserved, documentation or
 * IPv6 unique-local space are refused (unless the development flag allows
 * private targets). IPv4-mapped and NAT64 IPv6 addresses are checked as the
 * IPv4 address they embed.
 */
import { isIP } from 'node:net';

type Cidr = [bigint, number];

function v4ToInt(ip: string): bigint {
  return ip.split('.').reduce((acc, octet) => (acc << 8n) + BigInt(Number(octet)), 0n);
}

function v6ToInt(ip: string): bigint {
  let address = ip.toLowerCase();
  const zone = address.indexOf('%');
  if (zone >= 0) address = address.slice(0, zone);
  // Trailing embedded IPv4 (e.g. ::ffff:10.0.0.1).
  const lastColon = address.lastIndexOf(':');
  const tail = address.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = v4ToInt(tail);
    address = `${address.slice(0, lastColon + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const [head, rest] = address.split('::') as [string, string | undefined];
  const headParts = head ? head.split(':') : [];
  const restParts = rest !== undefined && rest !== '' ? rest.split(':') : [];
  const missing = 8 - headParts.length - restParts.length;
  const groups = rest !== undefined ? [...headParts, ...Array(missing).fill('0'), ...restParts] : headParts;
  return groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g || '0', 16)), 0n);
}

function cidr4(base: string, bits: number): Cidr {
  return [v4ToInt(base), bits];
}

function cidr6(base: string, bits: number): Cidr {
  return [v6ToInt(base), bits];
}

const BLOCKED_V4: Cidr[] = [
  cidr4('0.0.0.0', 8), cidr4('10.0.0.0', 8), cidr4('100.64.0.0', 10), cidr4('127.0.0.0', 8),
  cidr4('169.254.0.0', 16), cidr4('172.16.0.0', 12), cidr4('192.0.0.0', 24), cidr4('192.0.2.0', 24),
  cidr4('192.88.99.0', 24), cidr4('192.168.0.0', 16), cidr4('198.18.0.0', 15), cidr4('198.51.100.0', 24),
  cidr4('203.0.113.0', 24), cidr4('224.0.0.0', 4), cidr4('240.0.0.0', 4),
];

const BLOCKED_V6: Cidr[] = [
  cidr6('::', 128), cidr6('::1', 128), cidr6('100::', 64), cidr6('2001:db8::', 32), cidr6('2001::', 32),
  cidr6('fc00::', 7), cidr6('fe80::', 10), cidr6('fec0::', 10), cidr6('ff00::', 8),
];

function inRange(value: bigint, [base, bits]: Cidr, width: number): boolean {
  const shift = BigInt(width - bits);
  return value >> shift === base >> shift;
}

/** True when `ip` must never be the target of an outbound request. Non-IP input is blocked. */
export function isBlockedAddress(ip: string): boolean {
  const family = isIP(ip.split('%')[0] ?? '');
  if (family === 4) {
    const value = v4ToInt(ip);
    return BLOCKED_V4.some((range) => inRange(value, range, 32));
  }
  if (family === 6) {
    const value = v6ToInt(ip);
    // IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96): check the embedded IPv4.
    if (inRange(value, cidr6('::ffff:0:0', 96), 128) || inRange(value, cidr6('64:ff9b::', 96), 128)) {
      const v4 = value & 0xffffffffn;
      return BLOCKED_V4.some((range) => inRange(v4, range, 32));
    }
    return BLOCKED_V6.some((range) => inRange(value, range, 128));
  }
  return true;
}

/**
 * Registration-time URL policy for webhook and back-channel logout targets:
 * absolute HTTPS, no credentials, no fragment, and not a literal blocked IP.
 * (Names are resolved and re-checked at send time.)
 */
export function validateOutboundUrl(raw: string, options: { allowPrivate: boolean }): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return 'must be an absolute URL';
  }
  if (url.protocol !== 'https:' && !(options.allowPrivate && url.protocol === 'http:')) return 'must use https';
  if (url.username || url.password) return 'must not contain credentials';
  if (url.hash) return 'must not contain a fragment';
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) && isBlockedAddress(host) && !options.allowPrivate) return 'must not target a private or reserved address';
  if (!options.allowPrivate && (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal') || host.endsWith('.local'))) {
    return 'must not target an internal host name';
  }
  return null;
}
