/**
 * Legal documents and acceptance (§6.5).
 *
 * - Signup requires explicit acceptance of the CURRENT version of every
 *   document type.
 * - Publishing a version with `isMaterialChange = true` makes the user's next
 *   authorization pause at an acceptance step (before any code is issued).
 *   Non-material versions never interrupt.
 * - Acceptances are append-only legal proof, retained after deletion.
 */
export type LegalDocumentType = 'terms_of_service' | 'privacy_policy';

export interface LegalDocument {
  id: string;
  type: LegalDocumentType;
  version: string;
  isMaterialChange: boolean;
  contentUrl: string;
  contentSha256: string;
  publishedAt: Date;
}

export interface AcceptedDocument {
  documentId: string;
  type: LegalDocumentType;
  publishedAt: Date;
}

/**
 * Documents the user must (re-)accept: for each type, the latest material
 * version, unless the user accepted it or any later version of that type.
 */
export function requiredAcceptances(
  latestMaterialByType: readonly LegalDocument[],
  accepted: readonly AcceptedDocument[],
): LegalDocument[] {
  return latestMaterialByType.filter((material) =>
    !accepted.some((a) => a.type === material.type && (a.documentId === material.id || a.publishedAt >= material.publishedAt)),
  );
}

/** The latest published version of each type (what signup must accept). */
export function currentByType(documents: readonly LegalDocument[], now: Date): LegalDocument[] {
  const latest = new Map<LegalDocumentType, LegalDocument>();
  for (const doc of documents) {
    if (doc.publishedAt > now) continue;
    const existing = latest.get(doc.type);
    if (!existing || doc.publishedAt > existing.publishedAt) latest.set(doc.type, doc);
  }
  return [...latest.values()];
}
