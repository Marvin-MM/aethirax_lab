/** Parsed, non-identifying device description stored on a session (§7.5). */
export interface DeviceInfo {
  browser: string | null;
  os: string | null;
  deviceType: 'desktop' | 'mobile' | 'tablet' | 'other';
  /** Short human label, e.g. "Chrome on macOS". */
  label: string;
}

/** Coarse location: country, and city only when a GeoIP database is configured. */
export interface CoarseLocation {
  country: string | null;
  city: string | null;
}

/**
 * Masks an IP for user-facing output: IPv4 keeps the first two octets,
 * IPv6 the first three hextets.
 */
export function maskIp(ip: string): string {
  if (!ip) return '';
  if (ip.includes(':')) {
    const parts = ip.split(':').filter(Boolean);
    return `${parts.slice(0, 3).join(':')}:****`;
  }
  const octets = ip.split('.');
  if (octets.length !== 4) return '***';
  return `${octets[0]}.${octets[1]}.*.*`;
}
