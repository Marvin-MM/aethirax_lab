import type { AcceptedDocument, LegalDocument, LegalDocumentType } from '../domain/legal.js';

export interface PublishLegalDocumentInput {
  type: LegalDocumentType;
  version: string;
  isMaterialChange: boolean;
  contentUrl: string;
  contentSha256: string;
  publishedAt: Date;
}

export interface ILegalRepository {
  /** Every document published at or before `now`. */
  listPublished(now: Date): Promise<LegalDocument[]>;
  /** For each type, the latest material document published at or before `now`. */
  latestMaterialByType(now: Date): Promise<LegalDocument[]>;
  acceptedDocuments(userId: string): Promise<AcceptedDocument[]>;
  recordAcceptances(userId: string, documentIds: readonly string[], context: { ipAddress: string; userAgent: string }, tx?: unknown): Promise<void>;
  publish(input: PublishLegalDocumentInput): Promise<LegalDocument>;
}
