export interface ChainRow {
  seq: bigint;
  prevHash: string;
  entryHash: string;
  /** SHA-256 recomputed by the database from the row as it is now. */
  recomputed: string;
}

export interface IAuditChainReader {
  /** Rows with seq > afterSeq, ascending, at most `limit`. */
  readBatch(afterSeq: bigint, limit: number): Promise<ChainRow[]>;
}
