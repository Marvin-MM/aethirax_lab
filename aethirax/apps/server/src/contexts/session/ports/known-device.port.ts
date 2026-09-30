/** Devices (browser/OS/type fingerprint) and countries a user signed in from. */
export interface IKnownDeviceRepository {
  hasAny(userId: string): Promise<boolean>;
  /** Records the sighting; returns true when this (device, country) was already known. */
  recordSighting(userId: string, deviceHash: string, country: string | null, at: Date): Promise<boolean>;
}
