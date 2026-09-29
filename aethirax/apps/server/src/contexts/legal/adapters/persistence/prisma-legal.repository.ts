import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { ILegalRepository, PublishLegalDocumentInput } from '../../ports/legal-repository.port.js';
import type { AcceptedDocument, LegalDocument } from '../../domain/legal.js';

type Db = Pick<PrismaClientType, 'termsAcceptance'>;

interface Row {
  id: string;
  type: LegalDocument['type'];
  version: string;
  is_material_change: boolean;
  content_url: string;
  content_sha256: string;
  published_at: Date;
}

function toDomain(row: Row): LegalDocument {
  return {
    id: row.id,
    type: row.type,
    version: row.version,
    isMaterialChange: row.is_material_change,
    contentUrl: row.content_url,
    contentSha256: row.content_sha256,
    publishedAt: row.published_at,
  };
}

export class PrismaLegalRepository implements ILegalRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async listPublished(now: Date): Promise<LegalDocument[]> {
    const rows = await this.prisma.legalDocument.findMany({ where: { published_at: { lte: now } }, orderBy: { published_at: 'desc' } });
    return rows.map(toDomain);
  }

  async latestMaterialByType(now: Date): Promise<LegalDocument[]> {
    const rows = await this.prisma.legalDocument.findMany({
      where: { published_at: { lte: now }, is_material_change: true },
      orderBy: { published_at: 'desc' },
      distinct: ['type'],
    });
    return rows.map(toDomain);
  }

  async acceptedDocuments(userId: string): Promise<AcceptedDocument[]> {
    const rows = await this.prisma.termsAcceptance.findMany({
      where: { user_id: userId },
      include: { document: { select: { type: true, published_at: true } } },
    });
    return rows.map((r) => ({ documentId: r.document_id, type: r.document.type, publishedAt: r.document.published_at }));
  }

  async recordAcceptances(userId: string, documentIds: readonly string[], context: { ipAddress: string; userAgent: string }, tx?: unknown): Promise<void> {
    if (documentIds.length === 0) return;
    const db = (tx as Db | undefined) ?? this.prisma;
    await db.termsAcceptance.createMany({
      data: [...new Set(documentIds)].map((documentId) => ({
        user_id: userId,
        document_id: documentId,
        ip_address: context.ipAddress,
        user_agent: context.userAgent.slice(0, 512),
      })),
    });
  }

  async publish(input: PublishLegalDocumentInput): Promise<LegalDocument> {
    const row = await this.prisma.legalDocument.create({
      data: {
        type: input.type,
        version: input.version,
        is_material_change: input.isMaterialChange,
        content_url: input.contentUrl,
        content_sha256: input.contentSha256.toLowerCase(),
        published_at: input.publishedAt,
      },
    });
    return toDomain(row);
  }
}
