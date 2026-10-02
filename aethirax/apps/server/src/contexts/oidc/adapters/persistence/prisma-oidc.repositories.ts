/**
 * Prisma adapters for the OIDC provider: clients, grants, refresh tokens,
 * signing keys.
 */
import type { PrismaClientType } from '../../../../adapters/outbound/persistence/prisma-client.js';
import type { OAuthClient, ClientBranding } from '../../domain/client.js';
import type { Acr, AmrValue } from '../../../credential/domain/assurance.js';
import type {
  ClientSecretRecord,
  CreateGrantInput,
  GrantRecord,
  IClientRepository,
  IGrantRepository,
  IRefreshTokenRepository,
  ISigningKeyRepository,
  RefreshRotation,
  RefreshTokenRecord,
  RevokedGrant,
  SigningKeyRecord,
  SigningKeyStatus,
  NewClientRecord,
  ClientPatch,
} from '../../ports/oidc.ports.js';
import { DEFAULT_ID_TOKEN_ALG, isSigningAlg } from '../../domain/signing-alg.js';

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------
const clientInclude = {
  redirect_uris: { select: { uri: true } },
  post_logout_redirect_uris: { select: { uri: true } },
  return_urls: { select: { uri: true } },
} as const;

type ClientRow = Awaited<ReturnType<PrismaClientType['oAuthClient']['findUnique']>> & {
  redirect_uris: { uri: string }[];
  post_logout_redirect_uris: { uri: string }[];
  return_urls: { uri: string }[];
};

export function toClient(row: NonNullable<ClientRow>): OAuthClient {
  return {
    id: row.id,
    clientId: row.client_id,
    name: row.name,
    type: row.type,
    status: row.status,
    tokenEndpointAuthMethod: row.token_endpoint_auth_method === 'none' ? 'none' : 'client_secret_basic',
    idTokenSignedResponseAlg: isSigningAlg(row.id_token_signed_response_alg) ? row.id_token_signed_response_alg : DEFAULT_ID_TOKEN_ALG,
    allowedScopes: row.allowed_scopes,
    allowedResources: row.allowed_resources,
    accessTokenAudience: row.access_token_audience,
    accessTokenTtlSeconds: row.access_token_ttl_seconds,
    refreshIdleTtlSeconds: row.refresh_idle_ttl_seconds,
    refreshAbsoluteTtlSeconds: row.refresh_absolute_ttl_seconds,
    requireAuthTime: row.require_auth_time,
    defaultAcr: row.default_acr,
    backchannelLogoutUri: row.backchannel_logout_uri,
    backchannelLogoutSessionRequired: row.backchannel_logout_session_required,
    requireDpop: row.require_dpop,
    branding: (row.branding as ClientBranding | null) ?? null,
    redirectUris: row.redirect_uris.map((r) => r.uri),
    postLogoutRedirectUris: row.post_logout_redirect_uris.map((r) => r.uri),
    returnUrls: row.return_urls.map((r) => r.uri),
  };
}

export class PrismaClientRepository implements IClientRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async findByClientId(clientId: string): Promise<OAuthClient | null> {
    const row = await this.prisma.oAuthClient.findUnique({ where: { client_id: clientId }, include: clientInclude });
    return row ? toClient(row as NonNullable<ClientRow>) : null;
  }

  async findById(id: string): Promise<OAuthClient | null> {
    const row = await this.prisma.oAuthClient.findUnique({ where: { id }, include: clientInclude });
    return row ? toClient(row as NonNullable<ClientRow>) : null;
  }

  async activeSecrets(clientInternalId: string, now: Date): Promise<ClientSecretRecord[]> {
    const rows = await this.prisma.oAuthClientSecret.findMany({
      where: { client_id: clientInternalId, revoked_at: null, OR: [{ expires_at: null }, { expires_at: { gt: now } }] },
      orderBy: { created_at: 'desc' },
      take: 2,
    });
    return rows.map((r) => ({ id: r.id, secretHash: r.secret_hash, kid: r.kid, expiresAt: r.expires_at, revokedAt: r.revoked_at }));
  }

  async create(input: NewClientRecord): Promise<OAuthClient> {
    const row = await this.prisma.oAuthClient.create({
      data: {
        client_id: input.clientId,
        name: input.name,
        type: input.type,
        token_endpoint_auth_method: input.tokenEndpointAuthMethod,
        id_token_signed_response_alg: input.idTokenSignedResponseAlg,
        allowed_scopes: input.allowedScopes,
        allowed_resources: input.allowedResources,
        access_token_audience: input.accessTokenAudience,
        access_token_ttl_seconds: input.accessTokenTtlSeconds,
        refresh_idle_ttl_seconds: input.refreshIdleTtlSeconds,
        refresh_absolute_ttl_seconds: input.refreshAbsoluteTtlSeconds,
        require_auth_time: input.requireAuthTime,
        default_acr: input.defaultAcr,
        backchannel_logout_uri: input.backchannelLogoutUri,
        backchannel_logout_session_required: input.backchannelLogoutSessionRequired,
        require_dpop: input.requireDpop,
        ...(input.branding && { branding: input.branding }),
        redirect_uris: { create: input.redirectUris.map((uri) => ({ uri })) },
        post_logout_redirect_uris: { create: input.postLogoutRedirectUris.map((uri) => ({ uri })) },
        return_urls: { create: input.returnUrls.map((uri) => ({ uri })) },
      },
      include: clientInclude,
    });
    return toClient(row as NonNullable<ClientRow>);
  }

  async addSecret(clientInternalId: string, secret: { secretHash: string; kid: string; expiresAt: Date | null }): Promise<string> {
    const row = await this.prisma.oAuthClientSecret.create({
      data: { client_id: clientInternalId, secret_hash: secret.secretHash, kid: secret.kid, expires_at: secret.expiresAt },
    });
    return row.id;
  }

  async listAll(): Promise<OAuthClient[]> {
    const rows = await this.prisma.oAuthClient.findMany({ include: clientInclude, orderBy: { created_at: 'asc' } });
    return rows.map((r) => toClient(r as NonNullable<ClientRow>));
  }

  async update(clientInternalId: string, patch: ClientPatch): Promise<OAuthClient> {
    await this.prisma.$transaction(async (tx) => {
      await tx.oAuthClient.update({
        where: { id: clientInternalId },
        data: {
          ...(patch.name !== undefined && { name: patch.name }),
          ...(patch.branding !== undefined && { branding: (patch.branding ?? undefined) as never }),
          ...(patch.allowedScopes !== undefined && { allowed_scopes: patch.allowedScopes }),
          ...(patch.allowedResources !== undefined && { allowed_resources: patch.allowedResources }),
          ...(patch.accessTokenAudience !== undefined && { access_token_audience: patch.accessTokenAudience }),
          ...(patch.accessTokenTtlSeconds !== undefined && { access_token_ttl_seconds: patch.accessTokenTtlSeconds }),
          ...(patch.refreshIdleTtlSeconds !== undefined && { refresh_idle_ttl_seconds: patch.refreshIdleTtlSeconds }),
          ...(patch.refreshAbsoluteTtlSeconds !== undefined && { refresh_absolute_ttl_seconds: patch.refreshAbsoluteTtlSeconds }),
          ...(patch.defaultAcr !== undefined && { default_acr: patch.defaultAcr }),
          ...(patch.backchannelLogoutUri !== undefined && { backchannel_logout_uri: patch.backchannelLogoutUri }),
          ...(patch.idTokenSignedResponseAlg !== undefined && { id_token_signed_response_alg: patch.idTokenSignedResponseAlg }),
        },
      });
      if (patch.redirectUris) {
        await tx.oAuthClientRedirectUri.deleteMany({ where: { client_id: clientInternalId } });
        await tx.oAuthClientRedirectUri.createMany({ data: patch.redirectUris.map((uri) => ({ client_id: clientInternalId, uri })) });
      }
      if (patch.postLogoutRedirectUris) {
        await tx.oAuthClientPostLogoutRedirectUri.deleteMany({ where: { client_id: clientInternalId } });
        await tx.oAuthClientPostLogoutRedirectUri.createMany({ data: patch.postLogoutRedirectUris.map((uri) => ({ client_id: clientInternalId, uri })) });
      }
      if (patch.returnUrls) {
        await tx.oAuthClientReturnUrl.deleteMany({ where: { client_id: clientInternalId } });
        await tx.oAuthClientReturnUrl.createMany({ data: patch.returnUrls.map((uri) => ({ client_id: clientInternalId, uri })) });
      }
    });
    return (await this.findById(clientInternalId))!;
  }

  async setStatus(clientInternalId: string, status: 'active' | 'disabled'): Promise<void> {
    await this.prisma.oAuthClient.update({ where: { id: clientInternalId }, data: { status } });
  }

  async expireSecretsExcept(clientInternalId: string, keepIds: readonly string[], at: Date): Promise<void> {
    await this.prisma.oAuthClientSecret.updateMany({
      where: { client_id: clientInternalId, id: { notIn: [...keepIds] }, revoked_at: null, OR: [{ expires_at: null }, { expires_at: { gt: at } }] },
      data: { expires_at: at },
    });
  }
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------
type GrantRow = {
  id: string; user_id: string; client_id: string; sso_session_handle: string; scopes: string[]; resources: string[];
  acr: string; amr: string[]; auth_time: Date; created_at: Date; last_used_at: Date | null; revoked_at: Date | null;
};

function toGrant(row: GrantRow): GrantRecord {
  return {
    id: row.id,
    userId: row.user_id,
    clientInternalId: row.client_id,
    ssoSessionHandle: row.sso_session_handle,
    scopes: row.scopes,
    resources: row.resources,
    acr: row.acr as Acr,
    amr: row.amr as AmrValue[],
    authTime: row.auth_time,
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at,
    revokedAt: row.revoked_at,
  };
}

export class PrismaGrantRepository implements IGrantRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async create(input: CreateGrantInput): Promise<GrantRecord> {
    const row = await this.prisma.oAuthGrant.create({
      data: {
        user_id: input.userId,
        client_id: input.clientInternalId,
        sso_session_handle: input.ssoSessionHandle,
        scopes: input.scopes,
        resources: input.resources,
        acr: input.acr,
        amr: input.amr,
        auth_time: input.authTime,
      },
    });
    return toGrant(row);
  }

  async findById(id: string): Promise<GrantRecord | null> {
    const row = await this.prisma.oAuthGrant.findUnique({ where: { id } });
    return row ? toGrant(row) : null;
  }

  async existsForUserAndClient(userId: string, clientInternalId: string, excludeGrantId: string): Promise<boolean> {
    return (await this.prisma.oAuthGrant.count({ where: { user_id: userId, client_id: clientInternalId, NOT: { id: excludeGrantId } } })) > 0;
  }

  async touch(id: string, at: Date): Promise<void> {
    await this.prisma.oAuthGrant.updateMany({ where: { id, revoked_at: null }, data: { last_used_at: at } });
  }

  async revoke(ids: readonly string[], reason: string, at: Date): Promise<RevokedGrant[]> {
    if (ids.length === 0) return [];
    return this.prisma.$transaction(async (tx) => {
      const active = await tx.oAuthGrant.findMany({ where: { id: { in: [...ids] }, revoked_at: null }, select: { id: true, user_id: true, client_id: true, sso_session_handle: true } });
      if (active.length === 0) return [];
      const activeIds = active.map((g) => g.id);
      await tx.oAuthGrant.updateMany({ where: { id: { in: activeIds } }, data: { revoked_at: at, revoked_reason: reason.slice(0, 64) } });
      await tx.oAuthRefreshToken.updateMany({ where: { grant_id: { in: activeIds }, revoked_at: null }, data: { revoked_at: at } });
      return active.map((g) => ({ id: g.id, userId: g.user_id, clientInternalId: g.client_id, ssoSessionHandle: g.sso_session_handle }));
    });
  }

  async findActiveBySessions(handles: readonly string[], clientInternalId?: string): Promise<GrantRecord[]> {
    if (handles.length === 0) return [];
    const rows = await this.prisma.oAuthGrant.findMany({
      where: { sso_session_handle: { in: [...handles] }, revoked_at: null, ...(clientInternalId && { client_id: clientInternalId }) },
    });
    return rows.map(toGrant);
  }

  async findAllActive(limit: number): Promise<GrantRecord[]> {
    const rows = await this.prisma.oAuthGrant.findMany({ where: { revoked_at: null }, orderBy: { created_at: 'asc' }, take: limit });
    return rows.map(toGrant);
  }

  async findActiveByUser(userId: string, clientInternalId?: string): Promise<GrantRecord[]> {
    const rows = await this.prisma.oAuthGrant.findMany({
      where: { user_id: userId, revoked_at: null, ...(clientInternalId && { client_id: clientInternalId }) },
      orderBy: { created_at: 'asc' },
    });
    return rows.map(toGrant);
  }
}

// ---------------------------------------------------------------------------
// Refresh tokens
// ---------------------------------------------------------------------------
type RefreshRow = {
  id: string; grant_id: string; family_id: string; parent_id: string | null; successor_id: string | null;
  issued_at: Date; used_at: Date | null; idle_expires_at: Date; absolute_expires_at: Date; revoked_at: Date | null;
};

type RotationRow = RefreshRow & {
  g_id: string | null; g_user_id: string | null; g_client_id: string | null; g_sso_session_handle: string | null;
  g_scopes: string[] | null; g_resources: string[] | null; g_acr: string | null; g_amr: string[] | null; g_auth_time: Date | null;
  g_created_at: Date | null; g_last_used_at: Date | null; g_revoked_at: Date | null; user_ok: boolean | null;
  new_id: string | null; new_issued_at: Date | null; new_idle_expires_at: Date | null; new_absolute_expires_at: Date | null;
};

function toRefresh(row: RefreshRow): RefreshTokenRecord {
  return {
    id: row.id,
    grantId: row.grant_id,
    familyId: row.family_id,
    parentId: row.parent_id,
    successorId: row.successor_id,
    issuedAt: row.issued_at,
    usedAt: row.used_at,
    idleExpiresAt: row.idle_expires_at,
    absoluteExpiresAt: row.absolute_expires_at,
    revokedAt: row.revoked_at,
  };
}

export class PrismaRefreshTokenRepository implements IRefreshTokenRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async issue(input: { grantId: string; tokenHash: string; idleExpiresAt: Date; absoluteExpiresAt: Date }): Promise<RefreshTokenRecord> {
    const familyId = crypto.randomUUID();
    const row = await this.prisma.oAuthRefreshToken.create({
      data: {
        grant_id: input.grantId,
        family_id: familyId,
        token_hash: input.tokenHash,
        idle_expires_at: input.idleExpiresAt,
        absolute_expires_at: input.absoluteExpiresAt,
      },
    });
    return toRefresh(row);
  }

  /**
   * One statement, one round trip, one commit (§14.8): lock the presented
   * token, check its grant, client binding and user, insert the successor,
   * mark the token used and touch the grant. Concurrent presentations queue
   * on the row lock and re-read the token as updated, so exactly one rotates
   * and the others see it used (grace window or reuse).
   */
  async rotate(input: { tokenHash: string; successorHash: string; now: Date; graceMs: number; idleTtlSeconds: number; clientInternalId: string }): Promise<RefreshRotation> {
    const rows = await this.prisma.$queryRaw<RotationRow[]>`
      WITH cur AS (
        SELECT id, grant_id, family_id, parent_id, successor_id, issued_at, used_at, idle_expires_at, absolute_expires_at, revoked_at
        FROM oauth_refresh_tokens WHERE token_hash = ${input.tokenHash} FOR UPDATE
      ), g AS (
        SELECT gr.id, gr.user_id, gr.client_id, gr.sso_session_handle, gr.scopes, gr.resources, gr.acr, gr.amr, gr.auth_time,
               gr.created_at, gr.last_used_at, gr.revoked_at,
               (u.is_active AND u.status = 'active' AND NOT u.credential_reset_required) AS user_ok
        FROM cur JOIN oauth_grants gr ON gr.id = cur.grant_id JOIN users u ON u.id = gr.user_id
      ), ins AS (
        INSERT INTO oauth_refresh_tokens (id, grant_id, family_id, token_hash, parent_id, idle_expires_at, absolute_expires_at, issued_at)
        SELECT gen_random_uuid(), cur.grant_id, cur.family_id, ${input.successorHash}, cur.id,
               LEAST(${input.now}::timestamptz + make_interval(secs => ${input.idleTtlSeconds}), cur.absolute_expires_at),
               cur.absolute_expires_at, ${input.now}::timestamptz
        FROM cur JOIN g ON true
        WHERE g.client_id = ${input.clientInternalId}::uuid AND g.user_ok AND g.revoked_at IS NULL
          AND cur.used_at IS NULL AND cur.revoked_at IS NULL
          AND cur.idle_expires_at > ${input.now}::timestamptz AND cur.absolute_expires_at > ${input.now}::timestamptz
        RETURNING id, parent_id, issued_at, idle_expires_at, absolute_expires_at
      ), mark AS (
        UPDATE oauth_refresh_tokens t SET used_at = ${input.now}::timestamptz, successor_id = ins.id FROM ins WHERE t.id = ins.parent_id
      ), touch AS (
        UPDATE oauth_grants SET last_used_at = ${input.now}::timestamptz FROM ins, cur WHERE oauth_grants.id = cur.grant_id
      )
      SELECT cur.*, g.id AS g_id, g.user_id AS g_user_id, g.client_id AS g_client_id, g.sso_session_handle AS g_sso_session_handle,
             g.scopes AS g_scopes, g.resources AS g_resources, g.acr AS g_acr, g.amr AS g_amr, g.auth_time AS g_auth_time,
             g.created_at AS g_created_at, g.last_used_at AS g_last_used_at, g.revoked_at AS g_revoked_at, g.user_ok,
             ins.id AS new_id, ins.issued_at AS new_issued_at, ins.idle_expires_at AS new_idle_expires_at, ins.absolute_expires_at AS new_absolute_expires_at
      FROM cur LEFT JOIN g ON true LEFT JOIN ins ON true`;
    const row = rows[0];
    if (!row || !row.g_id) return { kind: 'invalid', reason: 'unknown' };
    const token = toRefresh(row);
    const grant = toGrant({
      id: row.g_id, user_id: row.g_user_id!, client_id: row.g_client_id!, sso_session_handle: row.g_sso_session_handle!,
      scopes: row.g_scopes!, resources: row.g_resources!, acr: row.g_acr!, amr: row.g_amr!, auth_time: row.g_auth_time!,
      created_at: row.g_created_at!, last_used_at: row.g_last_used_at, revoked_at: row.g_revoked_at,
    });
    if (grant.clientInternalId !== input.clientInternalId) return { kind: 'invalid', reason: 'client_mismatch' };
    if (!row.user_ok) return { kind: 'invalid', reason: 'user_inactive' };

    if (row.new_id) {
      const successor: RefreshTokenRecord = {
        id: row.new_id, grantId: token.grantId, familyId: token.familyId, parentId: token.id, successorId: null,
        issuedAt: row.new_issued_at!, usedAt: null, idleExpiresAt: row.new_idle_expires_at!, absoluteExpiresAt: row.new_absolute_expires_at!, revokedAt: null,
      };
      return { kind: 'rotated', previous: { ...token, usedAt: input.now, successorId: successor.id }, successor, grant: { ...grant, lastUsedAt: input.now } };
    }
    if (token.revokedAt || grant.revokedAt) return { kind: 'invalid', reason: 'revoked' };
    if (token.usedAt) {
      if (input.now.getTime() - token.usedAt.getTime() <= input.graceMs) return { kind: 'grace', previous: token, grant };
      // Reuse outside the grace window: the family dies now; the caller
      // revokes the grant (audit + back-channel logout). A concurrent
      // rotation of a later family member is blocked by this update's row
      // locks, or revoked by it.
      await this.prisma.oAuthRefreshToken.updateMany({ where: { family_id: token.familyId, revoked_at: null }, data: { revoked_at: input.now } });
      return { kind: 'reuse', previous: token, grant };
    }
    return { kind: 'invalid', reason: 'expired' };
  }

  async findByHash(tokenHash: string): Promise<{ token: RefreshTokenRecord; grant: GrantRecord } | null> {
    const row = await this.prisma.oAuthRefreshToken.findUnique({ where: { token_hash: tokenHash }, include: { grant: true } });
    return row ? { token: toRefresh(row), grant: toGrant(row.grant) } : null;
  }

  async revokeFamily(familyId: string, at: Date): Promise<void> {
    await this.prisma.oAuthRefreshToken.updateMany({ where: { family_id: familyId, revoked_at: null }, data: { revoked_at: at } });
  }

  async revokeByGrants(grantIds: readonly string[], at: Date): Promise<void> {
    if (grantIds.length === 0) return;
    await this.prisma.oAuthRefreshToken.updateMany({ where: { grant_id: { in: [...grantIds] }, revoked_at: null }, data: { revoked_at: at } });
  }
}

// ---------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------
const SIGNING_KEY_LOCK = 0x5369676e; // "Sign"

export class PrismaSigningKeyRepository implements ISigningKeyRepository {
  constructor(private readonly prisma: PrismaClientType) {}

  async list(statuses: readonly SigningKeyStatus[]): Promise<SigningKeyRecord[]> {
    const rows = await this.prisma.signingKey.findMany({ where: { status: { in: [...statuses] } }, orderBy: { created_at: 'asc' } });
    return rows.map((r) => {
      if (!isSigningAlg(r.alg)) throw new Error(`Unsupported signing key algorithm ${r.alg} (kid ${r.kid})`);
      return {
        kid: r.kid,
        alg: r.alg,
        publicJwk: r.public_jwk as Record<string, unknown>,
        privateKeyEncrypted: r.private_key_encrypted,
        kekKid: r.kek_kid,
        status: r.status,
        createdAt: r.created_at,
        activatedAt: r.activated_at,
        retireAfter: r.retire_after,
      };
    });
  }

  async insert(record: SigningKeyRecord): Promise<void> {
    await this.prisma.signingKey.create({
      data: {
        kid: record.kid,
        alg: record.alg,
        public_jwk: record.publicJwk as never,
        private_key_encrypted: record.privateKeyEncrypted,
        kek_kid: record.kekKid,
        status: record.status,
        activated_at: record.activatedAt,
        retire_after: record.retireAfter,
      },
    });
  }

  async withLock<T>(fn: () => Promise<T>): Promise<T> {
    return this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(${SIGNING_KEY_LOCK})`;
      return fn();
    }, { timeout: 30_000 });
  }

  async updateStatus(kid: string, status: SigningKeyStatus, fields: { activatedAt?: Date; retireAfter?: Date | null; retiredAt?: Date }): Promise<void> {
    await this.prisma.signingKey.update({
      where: { kid },
      data: {
        status,
        ...(fields.activatedAt !== undefined && { activated_at: fields.activatedAt }),
        ...(fields.retireAfter !== undefined && { retire_after: fields.retireAfter }),
        ...(fields.retiredAt !== undefined && { retired_at: fields.retiredAt }),
      },
    });
  }
}
