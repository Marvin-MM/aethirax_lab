/**
 * Ports of the OIDC provider context.
 */
import type { OAuthClient } from '../domain/client.js';
import type { Acr, AmrValue } from '../../credential/domain/assurance.js';

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------
export interface ClientSecretRecord {
  id: string;
  secretHash: string;
  kid: string;
  expiresAt: Date | null;
  revokedAt: Date | null;
}

export type NewClientRecord = Omit<OAuthClient, 'id' | 'status'>;

export interface IClientRepository {
  findByClientId(clientId: string): Promise<OAuthClient | null>;
  findById(id: string): Promise<OAuthClient | null>;
  activeSecrets(clientInternalId: string, now: Date): Promise<ClientSecretRecord[]>;
  create(input: NewClientRecord): Promise<OAuthClient>;
  addSecret(clientInternalId: string, secret: { secretHash: string; kid: string; expiresAt: Date | null }): Promise<string>;
  listAll(): Promise<OAuthClient[]>;
  update(clientInternalId: string, patch: ClientPatch): Promise<OAuthClient>;
  setStatus(clientInternalId: string, status: 'active' | 'disabled'): Promise<void>;
  /** Rotation: every secret except `keepIds` expires at `at`. */
  expireSecretsExcept(clientInternalId: string, keepIds: readonly string[], at: Date): Promise<void>;
}

export type ClientPatch = Partial<Pick<OAuthClient,
  'name' | 'branding' | 'allowedScopes' | 'allowedResources' | 'accessTokenAudience' | 'accessTokenTtlSeconds'
  | 'refreshIdleTtlSeconds' | 'refreshAbsoluteTtlSeconds' | 'defaultAcr' | 'backchannelLogoutUri'
  | 'redirectUris' | 'postLogoutRedirectUris' | 'returnUrls' | 'idTokenSignedResponseAlg'>>;

// ---------------------------------------------------------------------------
// Grants and refresh tokens
// ---------------------------------------------------------------------------
export interface GrantRecord {
  id: string;
  userId: string;
  clientInternalId: string;
  ssoSessionHandle: string;
  scopes: string[];
  resources: string[];
  acr: Acr;
  amr: AmrValue[];
  authTime: Date;
  createdAt: Date;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
}

export interface CreateGrantInput {
  userId: string;
  clientInternalId: string;
  ssoSessionHandle: string;
  scopes: string[];
  resources: string[];
  acr: Acr;
  amr: AmrValue[];
  authTime: Date;
}

export interface RevokedGrant {
  id: string;
  userId: string;
  clientInternalId: string;
  ssoSessionHandle: string;
}

export interface IGrantRepository {
  create(input: CreateGrantInput): Promise<GrantRecord>;
  findById(id: string): Promise<GrantRecord | null>;
  /** True if the user already had a (possibly revoked) grant for this client. */
  existsForUserAndClient(userId: string, clientInternalId: string, excludeGrantId: string): Promise<boolean>;
  touch(id: string, at: Date): Promise<void>;
  revoke(ids: readonly string[], reason: string, at: Date): Promise<RevokedGrant[]>;
  /** Active grants created under any of the given SSO sessions (optionally for one client). */
  findActiveBySessions(handles: readonly string[], clientInternalId?: string): Promise<GrantRecord[]>;
  findActiveByUser(userId: string, clientInternalId?: string): Promise<GrantRecord[]>;
  /** Every active grant (batched), for key-compromise revocation. */
  findAllActive(limit: number): Promise<GrantRecord[]>;
}

export interface RefreshTokenRecord {
  id: string;
  grantId: string;
  familyId: string;
  parentId: string | null;
  successorId: string | null;
  issuedAt: Date;
  usedAt: Date | null;
  idleExpiresAt: Date;
  absoluteExpiresAt: Date;
  revokedAt: Date | null;
}

export type RefreshRotation =
  | { kind: 'rotated'; previous: RefreshTokenRecord; successor: RefreshTokenRecord; grant: GrantRecord }
  | { kind: 'grace'; previous: RefreshTokenRecord; grant: GrantRecord }
  | { kind: 'reuse'; previous: RefreshTokenRecord; grant: GrantRecord }
  | { kind: 'invalid'; reason: string };

export interface IRefreshTokenRepository {
  /** Issues the first token of a new family. */
  issue(input: { grantId: string; tokenHash: string; idleExpiresAt: Date; absoluteExpiresAt: Date }): Promise<RefreshTokenRecord>;
  /**
   * Atomically rotates (row-locked): marks the presented token used and
   * creates its successor in the same family — only for the client the grant
   * belongs to and while the user may still sign in (otherwise `invalid`).
   * A token already used within `graceMs` yields `grace`; used earlier yields
   * `reuse` AND revokes the whole family (the caller then revokes the grant).
   */
  rotate(input: {
    tokenHash: string;
    successorHash: string;
    now: Date;
    graceMs: number;
    idleTtlSeconds: number;
    clientInternalId: string;
  }): Promise<RefreshRotation>;
  findByHash(tokenHash: string): Promise<{ token: RefreshTokenRecord; grant: GrantRecord } | null>;
  revokeFamily(familyId: string, at: Date): Promise<void>;
  revokeByGrants(grantIds: readonly string[], at: Date): Promise<void>;
}

// ---------------------------------------------------------------------------
// Authorization codes (Redis, 60 s, single-use)
// ---------------------------------------------------------------------------
export interface AuthorizationCodeData {
  grantId: string;
  userId: string;
  clientId: string;
  redirectUri: string;
  /** Null only for conformance-test clients that sent no PKCE. */
  codeChallenge: string | null;
  nonce: string | null;
  sid: string;
  acr: Acr;
  amr: AmrValue[];
  authTime: number;
  scopes: string[];
  resource: string | null;
}

export interface IAuthorizationCodeStore {
  save(codeHash: string, data: AuthorizationCodeData, ttlSeconds: number): Promise<void>;
  /** Atomic get-and-delete. Null when unknown, expired or already redeemed. */
  consume(codeHash: string): Promise<AuthorizationCodeData | null>;
  /** Remembers a redeemed code (→ grant) so a replay can revoke what it issued. */
  markRedeemed(codeHash: string, grantId: string, ttlSeconds: number): Promise<void>;
  redeemedGrant(codeHash: string): Promise<string | null>;
}

// ---------------------------------------------------------------------------
// Access tokens: jti → grant (for introspection) and the revocation denylist
// ---------------------------------------------------------------------------
export interface IAccessTokenRegistry {
  register(jti: string, grantId: string, ttlSeconds: number): Promise<void>;
  grantOf(jti: string): Promise<string | null>;
  deny(jti: string, ttlSeconds: number): Promise<void>;
  isDenied(jti: string): Promise<boolean>;
}

// ---------------------------------------------------------------------------
// Refresh grace window: the already-issued successor response, encrypted
// ---------------------------------------------------------------------------
export interface IRefreshGraceCache {
  put(previousTokenHash: string, response: string, ttlSeconds: number): Promise<void>;
  get(previousTokenHash: string): Promise<string | null>;
}

// ---------------------------------------------------------------------------
// Signing keys (§8.9) — KMS-ready
// ---------------------------------------------------------------------------
export type SigningKeyStatus = 'next' | 'active' | 'retiring' | 'retired';

export { SIGNING_ALGS, isSigningAlg, type SigningAlg } from '../domain/signing-alg.js';
import type { SigningAlg } from '../domain/signing-alg.js';

export interface SigningKeyRecord {
  kid: string;
  alg: SigningAlg;
  publicJwk: Record<string, unknown>;
  privateKeyEncrypted: string;
  kekKid: string;
  status: SigningKeyStatus;
  createdAt: Date;
  activatedAt: Date | null;
  retireAfter: Date | null;
}

export interface ISigningKeyRepository {
  list(statuses: readonly SigningKeyStatus[]): Promise<SigningKeyRecord[]>;
  insert(record: SigningKeyRecord): Promise<void>;
  /** Runs `fn` while holding a transaction-scoped advisory lock (serialises key lifecycle changes). */
  withLock<T>(fn: () => Promise<T>): Promise<T>;
  updateStatus(kid: string, status: SigningKeyStatus, fields: { activatedAt?: Date; retireAfter?: Date | null; retiredAt?: Date }): Promise<void>;
}

/** Wraps private key material; local AES key ring today, KMS/HSM tomorrow. */
export interface IKeyEncryption {
  encrypt(plaintext: string): Promise<{ kekKid: string; ciphertext: string }>;
  decrypt(ciphertext: string, kekKid: string): Promise<string>;
}

/** Token signing (§8.9) as a port: a KMS/HSM adapter can replace local keys without touching use cases. */
export interface ITokenSigner {
  /** Signs with the active key of `alg` (default ES256). */
  sign(claims: Record<string, unknown>, typ: string, alg?: SigningAlg): Promise<string>;
  /** Public keys to publish: `next`, `active` and `retiring`. */
  publicJwks(): Promise<{ keys: Record<string, unknown>[] }>;
  /** Verifies a JWT this provider issued (any published key of the accepted algorithms; default all). */
  verify(token: string, options: { typ?: string; audience?: string; clockToleranceSeconds?: number; allowExpired?: boolean; algorithms?: readonly SigningAlg[] }): Promise<Record<string, unknown>>;
}
