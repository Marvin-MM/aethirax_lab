import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { IKnownDeviceRepository } from '../../ports/known-device.port.js';

export class PrismaKnownDeviceRepository implements IKnownDeviceRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async hasAny(userId: string): Promise<boolean> {
    return (await this.prisma.userKnownDevice.count({ where: { user_id: userId }, take: 1 })) > 0;
  }

  async recordSighting(userId: string, deviceHash: string, country: string | null, at: Date): Promise<boolean> {
    // NULL countries never collide in a unique index, so match them explicitly.
    const existing = await this.prisma.userKnownDevice.findFirst({ where: { user_id: userId, device_hash: deviceHash, country } });
    if (existing) {
      await this.prisma.userKnownDevice.update({ where: { id: existing.id }, data: { last_seen_at: at } });
      return true;
    }
    try {
      await this.prisma.userKnownDevice.create({ data: { user_id: userId, device_hash: deviceHash, country, first_seen_at: at, last_seen_at: at } });
      return false;
    } catch {
      return true; // concurrent sign-in recorded it first
    }
  }
}
