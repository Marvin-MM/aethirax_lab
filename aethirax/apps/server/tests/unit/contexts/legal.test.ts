import { describe, expect, test } from 'bun:test';
import { requiredAcceptances, currentByType, type LegalDocument } from '../../../src/contexts/legal/domain/legal.js';

function doc(id: string, type: LegalDocument['type'], publishedAt: string, isMaterialChange: boolean): LegalDocument {
  return { id, type, version: id, isMaterialChange, contentUrl: 'https://x/' + id, contentSha256: 'a'.repeat(64), publishedAt: new Date(publishedAt) };
}

describe('legal acceptance rules (§6.5)', () => {
  const tos1 = doc('tos1', 'terms_of_service', '2026-01-01', true);
  const tos2 = doc('tos2', 'terms_of_service', '2026-03-01', false); // non-material
  const tos3 = doc('tos3', 'terms_of_service', '2026-06-01', true); // material
  const pp1 = doc('pp1', 'privacy_policy', '2026-01-01', true);

  test('a user who never accepted anything must accept the latest material version of each type', () => {
    expect(requiredAcceptances([tos1, pp1], []).map((d) => d.id).sort()).toEqual(['pp1', 'tos1']);
  });

  test('a non-material update does not interrupt a user who accepted the earlier material version', () => {
    const accepted = [{ documentId: 'tos1', type: 'terms_of_service' as const, publishedAt: tos1.publishedAt }, { documentId: 'pp1', type: 'privacy_policy' as const, publishedAt: pp1.publishedAt }];
    // tos2 is newer but non-material; the latest MATERIAL tos is still tos1.
    expect(requiredAcceptances([tos1, pp1], accepted)).toEqual([]);
  });

  test('a material update interrupts until accepted', () => {
    const accepted = [{ documentId: 'tos1', type: 'terms_of_service' as const, publishedAt: tos1.publishedAt }, { documentId: 'pp1', type: 'privacy_policy' as const, publishedAt: pp1.publishedAt }];
    expect(requiredAcceptances([tos3, pp1], accepted).map((d) => d.id)).toEqual(['tos3']);
  });

  test('accepting a later version satisfies an earlier material requirement', () => {
    const tos4 = doc('tos4', 'terms_of_service', '2026-07-01', false);
    const accepted = [{ documentId: 'tos4', type: 'terms_of_service' as const, publishedAt: tos4.publishedAt }];
    expect(requiredAcceptances([tos3], accepted)).toEqual([]);
  });

  test('currentByType picks the latest published version, ignoring future-dated ones', () => {
    const future = doc('tos9', 'terms_of_service', '2099-01-01', true);
    const current = currentByType([tos1, tos2, tos3, pp1, future], new Date('2026-09-29'));
    expect(current.map((d) => d.id).sort()).toEqual(['pp1', 'tos3']);
  });
});
