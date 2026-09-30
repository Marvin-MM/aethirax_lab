import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { IKillSwitchRepository, KillSwitchRecord } from '../../ports/kill-switch.port.js';

type Row = { key: string; enabled: boolean; reason: string | null; updated_by: string | null; updated_at: Date };
const toRecord = (r: Row): KillSwitchRecord => ({ key: r.key, enabled: r.enabled, reason: r.reason, updatedBy: r.updated_by, updatedAt: r.updated_at });

export class PrismaKillSwitchRepository implements IKillSwitchRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async find(key: string): Promise<KillSwitchRecord | null> {
    const row = await this.prisma.killSwitch.findUnique({ where: { key } });
    return row ? toRecord(row) : null;
  }

  async list(): Promise<KillSwitchRecord[]> {
    return (await this.prisma.killSwitch.findMany({ orderBy: { key: 'asc' } })).map(toRecord);
  }

  async upsert(key: string, enabled: boolean, reason: string | null, updatedBy: string | null): Promise<KillSwitchRecord> {
    return toRecord(await this.prisma.killSwitch.upsert({
      where: { key },
      create: { key, enabled, reason, updated_by: updatedBy },
      update: { enabled, reason, updated_by: updatedBy },
    }));
  }
}
