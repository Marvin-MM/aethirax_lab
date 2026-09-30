/**
 * Audit hash chain verification (§14.4): walks the chain in `seq` order and
 * checks, for every row, that (1) its entry_hash matches the hash recomputed
 * from its current contents and (2) its prev_hash is the previous row's
 * entry_hash. Any break raises a `critical` alert (audit event + error log).
 * Runs daily and on demand (Admin API). External anchoring is deferred.
 */
import type { IAuditChainReader } from '../ports/audit-chain.port.js';
import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export type ChainVerification =
  | { ok: true; checked: number; lastSeq: string | null }
  | { ok: false; checked: number; brokenAtSeq: string; reason: 'row_modified' | 'link_broken' };

export class AuditChainVerifier {
  constructor(
    private readonly reader: IAuditChainReader,
    private readonly audit: IAuditLogRepository,
    private readonly alert: (message: string, details: Record<string, unknown>) => void,
    private readonly batchSize = 1000,
  ) {}

  async verify(): Promise<ChainVerification> {
    let after = 0n;
    let expectedPrev = '';
    let checked = 0;
    for (;;) {
      const batch = await this.reader.readBatch(after, this.batchSize);
      if (batch.length === 0) break;
      for (const row of batch) {
        checked++;
        const reason = row.recomputed !== row.entryHash ? 'row_modified' : row.prevHash !== expectedPrev ? 'link_broken' : null;
        if (reason) return this.broken(row.seq, reason, checked);
        expectedPrev = row.entryHash;
        after = row.seq;
      }
    }
    return { ok: true, checked, lastSeq: checked > 0 ? after.toString() : null };
  }

  private async broken(seq: bigint, reason: 'row_modified' | 'link_broken', checked: number): Promise<ChainVerification> {
    const details = { brokenAtSeq: seq.toString(), reason, checked };
    this.alert('[Audit] hash chain verification FAILED', details);
    await this.audit.create({
      id: crypto.randomUUID(),
      userId: null,
      eventType: AuditEventType.AUDIT_CHAIN_BROKEN,
      ipAddress: 'system',
      userAgent: 'aethirax',
      actorType: 'system',
      severity: 'critical',
      metadata: details,
    });
    return { ok: false, checked, brokenAtSeq: seq.toString(), reason };
  }
}
