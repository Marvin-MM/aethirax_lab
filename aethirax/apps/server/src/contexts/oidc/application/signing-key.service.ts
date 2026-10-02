/**
 * Signing key management (§8.9) with `jose` (no hand-rolled JOSE).
 *
 * Every supported algorithm (ES256, RS256) has its own key with the same
 * lifecycle; rotation, promotion and emergency rotation act on all of them
 * together, so there is always exactly one active key per algorithm.
 *
 * Lifecycle: next → active → retiring → retired.
 *   - JWKS publishes `next`, `active` and `retiring` keys.
 *   - Tokens are signed with the `active` key of the requested algorithm.
 *   - Rotation: stage `next` → wait at least the JWKS cache TTL → promote it
 *     to `active`; the previous key becomes `retiring` until every token it
 *     signed has expired (longest ID/access token TTL + margin) → `retired`.
 *   - Emergency rotation (compromise): every published key is retired
 *     immediately and fresh keys become active; callers then revoke all
 *     grants (playbook: signing key compromise).
 */
import { calculateJwkThumbprint, createLocalJWKSet, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT, type JWK, type JWTPayload, type CryptoKey } from 'jose';
import { SIGNING_ALGS, type IKeyEncryption, type ISigningKeyRepository, type ITokenSigner, type SigningAlg, type SigningKeyRecord } from '../ports/oidc.ports.js';

const DEFAULT_ALG: SigningAlg = 'ES256';
const CACHE_MS = 30_000;
/** RSA modulus for RS256 keys (NIST SP 800-57: 2048 bits acceptable through 2030). */
const RSA_MODULUS_BITS = 2048;
/** Public members of a JWK, per key type (never copies private parameters). */
const PUBLIC_MEMBERS: Record<string, readonly string[]> = { EC: ['kty', 'crv', 'x', 'y'], RSA: ['kty', 'n', 'e'] };

interface ActiveKey {
  kid: string;
  key: CryptoKey;
  loadedAt: number;
}

export class SigningKeyService implements ITokenSigner {
  private active = new Map<SigningAlg, ActiveKey>();
  private jwksCache: { value: { keys: Record<string, unknown>[] }; loadedAt: number } | null = null;

  constructor(
    private readonly repo: ISigningKeyRepository,
    private readonly encryption: IKeyEncryption,
    private readonly issuer: string,
    /** Longest lifetime of a token signed by a key (ID/access token TTL maximum). */
    private readonly maxTokenLifetimeSeconds: number,
    private readonly retireMarginSeconds: number,
  ) {}

  /** Makes sure exactly one active key exists per algorithm (called at startup). */
  async ensureActiveKey(): Promise<void> {
    await this.repo.withLock(async () => {
      const active = await this.repo.list(['active']);
      for (const alg of SIGNING_ALGS) {
        if (!active.some((k) => k.alg === alg)) await this.repo.insert(await this.generate(alg, 'active'));
      }
    });
    this.invalidate();
  }

  async sign(claims: Record<string, unknown>, typ: string, alg: SigningAlg = DEFAULT_ALG): Promise<string> {
    const { kid, key } = await this.activeKey(alg);
    return new SignJWT(claims as JWTPayload).setProtectedHeader({ alg, kid, typ }).sign(key);
  }

  async publicJwks(): Promise<{ keys: Record<string, unknown>[] }> {
    if (this.jwksCache && Date.now() - this.jwksCache.loadedAt < CACHE_MS) return this.jwksCache.value;
    const keys = await this.repo.list(['next', 'active', 'retiring']);
    const value = { keys: keys.map((k) => ({ ...k.publicJwk, kid: k.kid, alg: k.alg, use: 'sig' })) };
    this.jwksCache = { value, loadedAt: Date.now() };
    return value;
  }

  async verify(token: string, options: { typ?: string; audience?: string; clockToleranceSeconds?: number; allowExpired?: boolean; algorithms?: readonly SigningAlg[] }): Promise<Record<string, unknown>> {
    const jwks = createLocalJWKSet((await this.publicJwks()) as { keys: JWK[] });
    const { payload } = await jwtVerify(token, jwks, {
      issuer: this.issuer,
      algorithms: [...(options.algorithms ?? SIGNING_ALGS)],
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

  /** Publishes a new `next` key per algorithm (not used for signing yet). Returns their kids. */
  async stageNext(): Promise<string[]> {
    const kids = await this.repo.withLock(async () => {
      if ((await this.repo.list(['next'])).length > 0) throw new Error('A next key is already staged');
      const staged: string[] = [];
      for (const alg of SIGNING_ALGS) {
        const record = await this.generate(alg, 'next');
        await this.repo.insert(record);
        staged.push(record.kid);
      }
      return staged;
    });
    this.invalidate();
    return kids;
  }

  /** next → active; the previous active key of the same algorithm → retiring until its tokens expire. */
  async promoteNext(now: Date = new Date()): Promise<string[]> {
    const kids = await this.repo.withLock(async () => {
      const next = await this.repo.list(['next']);
      if (next.length === 0) throw new Error('No next key is staged');
      const retireAfter = new Date(now.getTime() + (this.maxTokenLifetimeSeconds + this.retireMarginSeconds) * 1000);
      const active = await this.repo.list(['active']);
      for (const staged of next) {
        for (const current of active.filter((k) => k.alg === staged.alg)) {
          await this.repo.updateStatus(current.kid, 'retiring', { retireAfter });
        }
        await this.repo.updateStatus(staged.kid, 'active', { activatedAt: now });
      }
      return next.map((k) => k.kid);
    });
    this.invalidate();
    return kids;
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
  async emergencyRotate(now: Date = new Date()): Promise<{ newKids: string[]; retired: string[] }> {
    const result = await this.repo.withLock(async () => {
      const published = await this.repo.list(['next', 'active', 'retiring']);
      for (const key of published) await this.repo.updateStatus(key.kid, 'retired', { retiredAt: now, retireAfter: now });
      const newKids: string[] = [];
      for (const alg of SIGNING_ALGS) {
        const fresh = await this.generate(alg, 'active');
        await this.repo.insert({ ...fresh, activatedAt: now });
        newKids.push(fresh.kid);
      }
      return { newKids, retired: published.map((k) => k.kid) };
    });
    this.invalidate();
    return result;
  }

  // ---------------------------------------------------------------------------
  private invalidate(): void {
    this.active.clear();
    this.jwksCache = null;
  }

  private async activeKey(alg: SigningAlg): Promise<ActiveKey> {
    const cached = this.active.get(alg);
    if (cached && Date.now() - cached.loadedAt < CACHE_MS) return cached;
    const record = (await this.repo.list(['active'])).find((k) => k.alg === alg);
    if (!record) throw new Error(`No active ${alg} signing key`);
    const jwk = JSON.parse(await this.encryption.decrypt(record.privateKeyEncrypted, record.kekKid)) as JWK;
    const key = (await importJWK(jwk, alg)) as CryptoKey;
    const loaded = { kid: record.kid, key, loadedAt: Date.now() };
    this.active.set(alg, loaded);
    return loaded;
  }

  private async generate(alg: SigningAlg, status: 'next' | 'active'): Promise<SigningKeyRecord> {
    const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true, ...(alg === 'RS256' && { modulusLength: RSA_MODULUS_BITS }) });
    const exported = await exportJWK(publicKey);
    const privateJwk = await exportJWK(privateKey);
    const publicJwk = Object.fromEntries((PUBLIC_MEMBERS[exported.kty ?? ''] ?? []).map((m) => [m, exported[m as keyof JWK]]));
    const kid = await calculateJwkThumbprint(publicJwk as JWK);
    const { kekKid, ciphertext } = await this.encryption.encrypt(JSON.stringify(privateJwk));
    return {
      kid,
      alg,
      publicJwk,
      privateKeyEncrypted: ciphertext,
      kekKid,
      status,
      createdAt: new Date(),
      activatedAt: status === 'active' ? new Date() : null,
      retireAfter: null,
    };
  }
}
