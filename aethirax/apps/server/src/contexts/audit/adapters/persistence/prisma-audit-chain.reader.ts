import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { ChainRow, IAuditChainReader } from '../../ports/audit-chain.port.js';

export class PrismaAuditChainReader implements IAuditChainReader {
  constructor(private readonly prisma: PrismaClientType) {}

  async readBatch(afterSeq: bigint, limit: number): Promise<ChainRow[]> {
    // The hash is recomputed with the same SQL function the insert trigger
    // uses, so the canonical form lives in exactly one place.
    const rows = await this.prisma.$queryRaw<{ seq: bigint; prev_hash: string; entry_hash: string; recomputed: string }[]>`
      SELECT a.seq, a.prev_hash, a.entry_hash, audit_chain_hash(a, a.prev_hash) AS recomputed
      FROM audit_logs a
      WHERE a.seq > ${afterSeq}
      ORDER BY a.seq ASC
      LIMIT ${limit}`;
    return rows.map((r) => ({ seq: BigInt(r.seq), prevHash: r.prev_hash, entryHash: r.entry_hash, recomputed: r.recomputed }));
  }
}
