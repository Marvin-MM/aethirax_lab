/**
 * "New device or new country" sign-in notification (§10.5).
 *
 * The device fingerprint is coarse on purpose (browser family, OS family,
 * device type — never the raw user agent). The first sign-in of an account
 * only records the device; later sign-ins from an unseen device or country
 * notify the user.
 */
import { createHash } from 'node:crypto';
import type { SsoSession } from '../domain/sso-session.js';
import type { IKnownDeviceRepository } from '../ports/known-device.port.js';
import type { ISecurityNotifier } from '../../notification/ports/security-notifier.port.js';

export class NewSignInDetector {
  constructor(
    private readonly devices: IKnownDeviceRepository,
    private readonly notifier: ISecurityNotifier,
  ) {}

  async onSignIn(session: SsoSession, meta: { ipAddress: string }): Promise<void> {
    const core = session.state.core;
    const deviceHash = createHash('sha256').update(`${core.device.browser ?? '?'}|${core.device.os ?? '?'}|${core.device.deviceType}`).digest('hex');
    const country = core.location?.country ?? null;
    const hadDevices = await this.devices.hasAny(session.userId);
    const known = await this.devices.recordSighting(session.userId, deviceHash, country, new Date());
    if (!hadDevices || known) return;
    await this.notifier.notify({
      type: 'new_sign_in',
      userId: session.userId,
      recipients: [session.email],
      occurredAt: new Date(),
      eventId: session.handle,
      details: {
        ipAddress: meta.ipAddress,
        device: core.device.label,
        ...(core.location && { location: [core.location.city, core.location.country].filter(Boolean).join(', ') }),
      },
    });
  }
}
