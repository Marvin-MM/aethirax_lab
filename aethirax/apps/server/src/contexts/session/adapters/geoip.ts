/**
 * Coarse location for sessions (§7.5): country, plus city only when a
 * City-level GeoIP database is configured. Optional: with no database,
 * sessions simply have no location.
 */
import maxmind, { type CityResponse, type CountryResponse, type Reader } from 'maxmind';
import type { CoarseLocation } from '../domain/device.js';
import type { IGeoIpLookup } from '../application/session.service.js';

export const noGeoIp: IGeoIpLookup = { lookup: () => null };

export class MaxmindGeoIp implements IGeoIpLookup {
  private constructor(private readonly reader: Reader<CityResponse | CountryResponse>) {}

  static async open(path: string): Promise<MaxmindGeoIp> {
    return new MaxmindGeoIp(await maxmind.open<CityResponse | CountryResponse>(path));
  }

  lookup(ipAddress: string): CoarseLocation | null {
    if (!ipAddress || !maxmind.validate(ipAddress)) return null;
    const hit = this.reader.get(ipAddress);
    if (!hit) return null;
    const country = hit.country?.iso_code ?? null;
    const city = 'city' in hit ? (hit as CityResponse).city?.names?.en ?? null : null;
    return country || city ? { country, city } : null;
  }
}
