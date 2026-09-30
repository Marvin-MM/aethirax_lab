import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { Passkey } from '../../domain/passkey.js';
import type { IPasskeyRepository, NewPasskey } from '../../ports/passkey.ports.js';

type Row = Awaited<ReturnType<PrismaClientType['webAuthnCredential']['create']>>;

function toPasskey(row: Row): Passkey {
  return {
    id: row.id,
    userId: row.user_id,
    credentialId: row.credential_id,
    publicKey: new Uint8Array(row.public_key),
    signCount: Number(row.sign_count),
    transports: row.transports,
    aaguid: row.aaguid,
    backupEligible: row.backup_eligible,
    backupState: row.backup_state,
    deviceName: row.device_name,
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at,
    revokedAt: row.revoked_at,
  };
}

export class PrismaPasskeyRepository implements IPasskeyRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: NewPasskey): Promise<Passkey> {
    const row = await this.prisma.webAuthnCredential.create({
      data: {
        user_id: input.userId,
        credential_id: input.credentialId,
        public_key: Buffer.from(input.publicKey),
        sign_count: BigInt(input.signCount),
        transports: input.transports,
        aaguid: input.aaguid,
        backup_eligible: input.backupEligible,
        backup_state: input.backupState,
        device_name: input.deviceName,
      },
    });
    return toPasskey(row);
  }

  async findActiveByCredentialId(credentialId: string): Promise<Passkey | null> {
    const row = await this.prisma.webAuthnCredential.findFirst({ where: { credential_id: credentialId, revoked_at: null } });
    return row ? toPasskey(row) : null;
  }

  async listActive(userId: string): Promise<Passkey[]> {
    const rows = await this.prisma.webAuthnCredential.findMany({ where: { user_id: userId, revoked_at: null }, orderBy: { created_at: 'asc' } });
    return rows.map(toPasskey);
  }

  async findActiveById(userId: string, id: string): Promise<Passkey | null> {
    const row = await this.prisma.webAuthnCredential.findFirst({ where: { id, user_id: userId, revoked_at: null } });
    return row ? toPasskey(row) : null;
  }

  async recordUse(id: string, signCount: number | null, backupState: boolean, at: Date): Promise<void> {
    await this.prisma.webAuthnCredential.update({
      where: { id },
      data: { last_used_at: at, backup_state: backupState, ...(signCount !== null && { sign_count: BigInt(signCount) }) },
    });
  }

  async rename(userId: string, id: string, deviceName: string): Promise<boolean> {
    const result = await this.prisma.webAuthnCredential.updateMany({ where: { id, user_id: userId, revoked_at: null }, data: { device_name: deviceName } });
    return result.count === 1;
  }

  async revoke(userId: string, id: string, at: Date): Promise<boolean> {
    const result = await this.prisma.webAuthnCredential.updateMany({ where: { id, user_id: userId, revoked_at: null }, data: { revoked_at: at } });
    return result.count === 1;
  }

  async revokeAll(userId: string, at: Date): Promise<number> {
    const result = await this.prisma.webAuthnCredential.updateMany({ where: { user_id: userId, revoked_at: null }, data: { revoked_at: at } });
    return result.count;
  }
}
