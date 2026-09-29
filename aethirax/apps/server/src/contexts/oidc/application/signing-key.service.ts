/**
 * Signing key management (§8.9) with `jose` (no hand-rolled JOSE).
 *
 * Lifecycle: next → active → retiring → retired.
 *   - JWKS publishes `next`, `active` and `retiring` keys.
 *   - Tokens are signed with the `active` key only.
 *   - Rotation: stage `next` → wait at least the JWKS cache TTL → promote it
 *     to `active`; the previous key becomes `retiring` until every token it
 *     signed has expired (longest ID/access token TTL + margin) → `retired`.
 *   - Emergency rotation (compromise): every published key is retired
 *     immediately and a fresh key becomes active; callers then revoke all
 *     grants (playbook: signing key compromise).
 */
import { calculateJwkThumbprint, createLocalJWKSet, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT, type JWK, type JWTPayload, type CryptoKey } from 'jose';
import type { IKeyEncryption, ISigningKeyRepository, ITokenSigner, SigningKeyRecord } from '../ports/oidc.ports.js';

const ALG = 'ES256';
const CACHE_MS = 30_000;

interface ActiveKey {
  kid: string;
  key: CryptoKey;
  loadedAt: number;
}

export class SigningKeyService implements ITokenSigner {
  private active: ActiveKey | null = null;
  private jwksCache: { value: { keys: Record<string, unknown>[] }; loadedAt: number } | null = null;

  constructor(
    private readonly repo: ISigningKeyRepository,
    private readonly encryption: IKeyEncryption,
    private readonly issuer: string,
    /** Longest lifetime of a token signed by a key (ID/access token TTL maximum). */
    private readonly maxTokenLifetimeSeconds: number,
    private readonly retireMarginSeconds: number,
  ) {}

  /** Makes sure exactly one active key exists (called at startup). */
  async ensureActiveKey(): Promise<void> {
    await this.repo.withLock(async () => {
      const active = await this.repo.list(['active']);
      if (active.length === 0) {
        await this.repo.insert(await this.generate('active'));
      }
    });
    this.invalidate();
  }

  async sign(claims: Record<string, unknown>, typ: string): Promise<string> {
    const { kid, key } = await this.activeKey();
    return new SignJWT(claims as JWTPayload).setProtectedHeader({ alg: ALG, kid, typ }).sign(key);
  }

  async publicJwks(): Promise<{ keys: Record<string, unknown>[] }> {
    if (this.jwksCache && Date.now() - this.jwksCache.loadedAt < CACHE_MS) return this.jwksCache.value;
    const keys = await this.repo.list(['next', 'active', 'retiring']);
    const value = { keys: keys.map((k) => ({ ...k.publicJwk, kid: k.kid, alg: ALG, use: 'sig' })) };
    this.jwksCache = { value, loadedAt: Date.now() };
    return value;
  }

  async verify(token: string, options: { typ?: string; audience?: string; clockToleranceSeconds?: number; allowExpired?: boolean }): Promise<Record<string, unknown>> {
    const jwks = createLocalJWKSet((await this.publicJwks()) as { keys: JWK[] });
    const { payload } = await jwtVerify(token, jwks, {
      issuer: this.issuer,
      algorithms: [ALG],
      ...(options.typ && { typ: options.typ }),
      ...(options.audience && { audience: options.audience }),
      clockTolerance: options.clockToleranceSeconds ?? 60,
      // allowExpired: verify with a far-future current date (only for id_token_hint).
      ...(options.allowExpired && { currentDate: new Date(0) }),
    });
    return payload as Record<string, unknown>;
  }

  // ---------------------------------------------------------------------------
  // Lifecycle (Admin API)
  // ---------------------------------------------------------------------------
  async list(): Promise<SigningKeyRecord[]> {
    return this.repo.list(['next', 'active', 'retiring', 'retired']);
  }

  /** Publishes a new `next` key (it is not used for signing yet). */
  async stageNext(): Promise<string> {
    const kid = await this.repo.withLock(async () => {
      if ((await this.repo.list(['next'])).length > 0) throw new Error('A next key is already staged');
      const record = await this.generate('next');
      await this.repo.insert(record);
      return record.kid;
    });
    this.invalidate();
    return kid;
  }

  /** next → active; previous active → retiring until its tokens expire. */
  async promoteNext(now: Date = new Date()): Promise<string> {
    const kid = await this.repo.withLock(async () => {
      const [next] = await this.repo.list(['next']);
      if (!next) throw new Error('No next key is staged');
      const retireAfter = new Date(now.getTime() + (this.maxTokenLifetimeSeconds + this.retireMarginSeconds) * 1000);
      for (const current of await this.repo.list(['active'])) {
        await this.repo.updateStatus(current.kid, 'retiring', { retireAfter });
      }
      await this.repo.updateStatus(next.kid, 'active', { activatedAt: now });
      return next.kid;
    });
    this.invalidate();
    return kid;
  }

  /** retiring → retired once every token it signed has expired. */
  async retireExpired(now: Date = new Date()): Promise<string[]> {
    const retired = await this.repo.withLock(async () => {
      const done: string[] = [];
      for (const key of await this.repo.list(['retiring'])) {
        if (key.retireAfter && key.retireAfter <= now) {
          await this.repo.updateStatus(key.kid, 'retired', { retiredAt: now });
          done.push(key.kid);
        }
      }
      return done;
    });
    if (retired.length) this.invalidate();
    return retired;
  }

  /** Compromise: retire every published key now and activate a fresh one. */
  async emergencyRotate(now: Date = new Date()): Promise<{ newKid: string; retired: string[] }> {
    const result = await this.repo.withLock(async () => {
      const published = await this.repo.list(['next', 'active', 'retiring']);
      for (const key of published) await this.repo.updateStatus(key.kid, 'retired', { retiredAt: now, retireAfter: now });
      const fresh = await this.generate('active');
      await this.repo.insert({ ...fresh, activatedAt: now });
      return { newKid: fresh.kid, retired: published.map((k) => k.kid) };
    });
    this.invalidate();
    return result;
  }

  // ---------------------------------------------------------------------------
  private invalidate(): void {
    this.active = null;
    this.jwksCache = null;
  }

  private async activeKey(): Promise<ActiveKey> {
    if (this.active && Date.now() - this.active.loadedAt < CACHE_MS) return this.active;
    const [record] = await this.repo.list(['active']);
    if (!record) throw new Error('No active signing key');
    const jwk = JSON.parse(await this.encryption.decrypt(record.privateKeyEncrypted, record.kekKid)) as JWK;
    const key = (await importJWK(jwk, ALG)) as CryptoKey;
    this.active = { kid: record.kid, key, loadedAt: Date.now() };
    return this.active;
  }

  private async generate(status: 'next' | 'active'): Promise<SigningKeyRecord> {
    const { publicKey, privateKey } = await generateKeyPair(ALG, { extractable: true });
    const publicJwk = await exportJWK(publicKey);
    const privateJwk = await exportJWK(privateKey);
    const kid = await calculateJwkThumbprint(publicJwk);
    const { kekKid, ciphertext } = await this.encryption.encrypt(JSON.stringify(privateJwk));
    return {
      kid,
      alg: ALG,
      publicJwk: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y },
      privateKeyEncrypted: ciphertext,
      kekKid,
      status,
      createdAt: new Date(),
      activatedAt: status === 'active' ? new Date() : null,
      retireAfter: null,
    };
  }
}
