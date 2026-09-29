import type { IAuditLogRepository } from '../../../ports/outbound/index.js';
import type { ILegalRepository, PublishLegalDocumentInput } from '../ports/legal-repository.port.js';
import { currentByType, requiredAcceptances, type LegalDocument } from '../domain/legal.js';
import { AuthError, ValidationError } from '../../../shared/errors/index.js';
import { AuditEventType } from '../../../shared/types/index.js';

export class LegalService {
  constructor(
    private readonly repo: ILegalRepository,
    private readonly audit: IAuditLogRepository,
    private readonly clock: () => Date = () => new Date(),
  ) {}

  /** The current version of each document type (shown at signup). */
  async current(): Promise<LegalDocument[]> {
    return currentByType(await this.repo.listPublished(this.clock()), this.clock());
  }

  /** Material documents the user must accept before the next authorization completes. */
  async required(userId: string): Promise<LegalDocument[]> {
    const [material, accepted] = await Promise.all([
      this.repo.latestMaterialByType(this.clock()),
      this.repo.acceptedDocuments(userId),
    ]);
    return requiredAcceptances(material, accepted);
  }

  /**
   * Signup: every current document must be explicitly accepted. Returns the
   * ids to record once the user row exists (see `accept`).
   */
  async assertSignupAcceptance(acceptedDocumentIds: readonly string[]): Promise<string[]> {
    const current = await this.current();
    const missing = current.filter((doc) => !acceptedDocumentIds.includes(doc.id));
    if (missing.length > 0) {
      throw new AuthError('You must accept the current terms of service and privacy policy.', 'LEGAL_ACCEPTANCE_REQUIRED', 400);
    }
    return current.map((d) => d.id);
  }

  /** Records acceptance of current documents (append-only). */
  async accept(userId: string, documentIds: readonly string[], ctx: { ipAddress: string; userAgent: string }, tx?: unknown): Promise<void> {
    const current = new Set((await this.current()).map((d) => d.id));
    const unknown = documentIds.filter((id) => !current.has(id));
    if (unknown.length > 0) {
      throw new AuthError('Only the current version of a document can be accepted.', 'LEGAL_DOCUMENT_NOT_CURRENT', 400);
    }
    await this.repo.recordAcceptances(userId, documentIds, ctx, tx);
    await this.audit.create({
      id: crypto.randomUUID(),
      userId,
      eventType: AuditEventType.TERMS_ACCEPTED,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      metadata: { documentIds: [...documentIds] },
    });
  }

  /** Staff admin (Admin API). */
  async publish(input: PublishLegalDocumentInput, actor: { userId: string; ipAddress: string; userAgent: string }): Promise<LegalDocument> {
    if (!/^[0-9a-f]{64}$/i.test(input.contentSha256)) throw new ValidationError('content_sha256 must be a hex SHA-256 digest');
    if (!input.contentUrl.startsWith('https://')) throw new ValidationError('content_url must be an https URL');
    const doc = await this.repo.publish(input);
    await this.audit.create({
      id: crypto.randomUUID(),
      userId: actor.userId,
      eventType: AuditEventType.LEGAL_DOCUMENT_PUBLISHED,
      ipAddress: actor.ipAddress,
      userAgent: actor.userAgent,
      actorType: 'admin',
      severity: 'warning',
      metadata: { documentId: doc.id, type: doc.type, version: doc.version, material: doc.isMaterialChange },
    });
    return doc;
  }
}
