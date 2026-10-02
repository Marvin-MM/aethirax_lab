import { describe, expect, test } from 'bun:test';
import { decodeProtectedHeader } from 'jose';
import { SigningKeyService } from '../../../src/contexts/oidc/application/signing-key.service.js';
import type { IKeyEncryption, ISigningKeyRepository, SigningKeyRecord, SigningKeyStatus } from '../../../src/contexts/oidc/ports/oidc.ports.js';

const ISSUER = 'https://op.example.test';

class MemoryKeyRepo implements ISigningKeyRepository {
  readonly rows: SigningKeyRecord[] = [];
  async list(statuses: readonly SigningKeyStatus[]): Promise<SigningKeyRecord[]> {
    return this.rows.filter((r) => statuses.includes(r.status));
  }
  async insert(record: SigningKeyRecord): Promise<void> {
    this.rows.push({ ...record });
  }
  async withLock<T>(fn: () => Promise<T>): Promise<T> {
    return fn();
  }
  async updateStatus(kid: string, status: SigningKeyStatus, fields: { retireAfter?: Date | null }): Promise<void> {
    const row = this.rows.find((r) => r.kid === kid)!;
    row.status = status;
    if (fields.retireAfter !== undefined) row.retireAfter = fields.retireAfter;
  }
}

/** Test double: reversible, not encryption. */
const plainEncryption: IKeyEncryption = {
  encrypt: async (plaintext) => ({ kekKid: 'test', ciphertext: Buffer.from(plaintext).toString('base64') }),
  decrypt: async (ciphertext) => Buffer.from(ciphertext, 'base64').toString('utf8'),
};

function service(repo = new MemoryKeyRepo()): { repo: MemoryKeyRepo; keys: SigningKeyService } {
  return { repo, keys: new SigningKeyService(repo, plainEncryption, ISSUER, 3600, 300) };
}

const claims = (): Record<string, unknown> => ({ iss: ISSUER, sub: 'u1', aud: 'c1', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300 });

describe('signing keys: one lifecycle per algorithm (§8.9, OIDC Core §15.1)', () => {
  test('startup creates one active ES256 and one active RS256 key; JWKS publishes only public members', async () => {
    const { repo, keys } = service();
    await keys.ensureActiveKey();
    await keys.ensureActiveKey(); // idempotent
    expect(repo.rows.map((r) => `${r.alg}:${r.status}`).sort()).toEqual(['ES256:active', 'RS256:active']);

    const jwks = await keys.publicJwks();
    const byAlg = Object.fromEntries(jwks.keys.map((k) => [k['alg'], k]));
    expect(Object.keys(byAlg['ES256']!).sort()).toEqual(['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
    expect(Object.keys(byAlg['RS256']!).sort()).toEqual(['alg', 'e', 'kid', 'kty', 'n', 'use']);
    expect(Buffer.from(byAlg['RS256']!['n'] as string, 'base64url').length * 8).toBe(2048);
  });

  test('sign() uses the active key of the requested algorithm; verify() can restrict algorithms', async () => {
    const { keys } = service();
    await keys.ensureActiveKey();
    const es = await keys.sign(claims(), 'JWT');
    const rs = await keys.sign(claims(), 'JWT', 'RS256');
    expect(decodeProtectedHeader(es).alg).toBe('ES256');
    expect(decodeProtectedHeader(rs).alg).toBe('RS256');
    expect((await keys.verify(rs, { audience: 'c1' }))['sub']).toBe('u1');
    await expect(keys.verify(rs, { algorithms: ['ES256'] })).rejects.toThrow();
  });

  test('rotation stages, promotes and retires a key per algorithm', async () => {
    const { repo, keys } = service();
    await keys.ensureActiveKey();
    const original = repo.rows.map((r) => r.kid);
    const staged = await keys.stageNext();
    expect(staged).toHaveLength(2);
    await expect(keys.stageNext()).rejects.toThrow('already staged');

    const rsBefore = await keys.sign(claims(), 'JWT', 'RS256');
    await keys.promoteNext();
    const status = new Map(repo.rows.map((r) => [r.kid, r.status]));
    for (const kid of original) expect(status.get(kid)).toBe('retiring');
    for (const kid of staged) expect(status.get(kid)).toBe('active');
    expect(staged).toContain(decodeProtectedHeader(await keys.sign(claims(), 'JWT', 'RS256')).kid!);
    // Tokens signed by the retiring key still verify.
    expect((await keys.verify(rsBefore, {}))['sub']).toBe('u1');

    const emergency = await keys.emergencyRotate();
    expect(emergency.newKids).toHaveLength(2);
    expect((await keys.publicJwks()).keys.map((k) => k['kid']).sort()).toEqual([...emergency.newKids].sort());
  });
});
