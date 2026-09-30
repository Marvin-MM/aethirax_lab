export interface KillSwitchRecord {
  key: string;
  enabled: boolean;
  reason: string | null;
  updatedBy: string | null;
  updatedAt: Date;
}

export interface IKillSwitchRepository {
  find(key: string): Promise<KillSwitchRecord | null>;
  list(): Promise<KillSwitchRecord[]>;
  upsert(key: string, enabled: boolean, reason: string | null, updatedBy: string | null): Promise<KillSwitchRecord>;
}
