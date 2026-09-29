-- Phase 4: OIDC provider (clients, grants, refresh families, signing keys) and
-- the generalised event outbox.

-- CreateEnum
CREATE TYPE "OutboxEventKind" AS ENUM ('email', 'webhook', 'backchannel_logout');

-- ----------------------------------------------------------------------------
-- Generalise the e-mail outbox into the event outbox (§12.1) IN PLACE: rows,
-- constraints and indexes are renamed, never dropped.
-- ----------------------------------------------------------------------------
ALTER TYPE "EmailOutboxStatus" RENAME TO "OutboxStatus";
ALTER TYPE "OutboxStatus" ADD VALUE IF NOT EXISTS 'dead_letter';
ALTER TABLE "email_outbox" RENAME TO "outbox_events";
ALTER TABLE "outbox_events" RENAME CONSTRAINT "email_outbox_pkey" TO "outbox_events_pkey";
ALTER INDEX "email_outbox_idempotency_key_key" RENAME TO "outbox_events_idempotency_key_key";
ALTER INDEX "email_outbox_status_available_at_idx" RENAME TO "outbox_events_status_available_at_idx";
ALTER INDEX "email_outbox_processing_lease_idx" RENAME TO "outbox_events_processing_lease_idx";
ALTER TABLE "outbox_events"
  ADD COLUMN "kind" "OutboxEventKind" NOT NULL DEFAULT 'email',
  ADD COLUMN "event_id" UUID,
  ALTER COLUMN "to_address" DROP NOT NULL,
  ALTER COLUMN "template" DROP NOT NULL;
CREATE INDEX "outbox_events_kind_status_available_at_idx" ON "outbox_events"("kind", "status", "available_at");

-- CreateEnum
CREATE TYPE "OAuthClientType" AS ENUM ('confidential_web', 'native');

-- CreateEnum
CREATE TYPE "OAuthClientStatus" AS ENUM ('active', 'disabled');

-- CreateEnum
CREATE TYPE "SigningKeyStatus" AS ENUM ('next', 'active', 'retiring', 'retired');

-- CreateTable
CREATE TABLE "oauth_clients" (
    "id" UUID NOT NULL,
    "client_id" VARCHAR(128) NOT NULL,
    "name" VARCHAR(200) NOT NULL,
    "type" "OAuthClientType" NOT NULL,
    "status" "OAuthClientStatus" NOT NULL DEFAULT 'active',
    "token_endpoint_auth_method" VARCHAR(40) NOT NULL,
    "allowed_scopes" TEXT[],
    "allowed_resources" TEXT[],
    "access_token_audience" VARCHAR(512),
    "access_token_ttl_seconds" INTEGER NOT NULL DEFAULT 900,
    "refresh_idle_ttl_seconds" INTEGER NOT NULL,
    "refresh_absolute_ttl_seconds" INTEGER NOT NULL,
    "require_auth_time" BOOLEAN NOT NULL DEFAULT false,
    "default_acr" VARCHAR(100),
    "backchannel_logout_uri" TEXT,
    "backchannel_logout_session_required" BOOLEAN NOT NULL DEFAULT true,
    "require_dpop" BOOLEAN NOT NULL DEFAULT false,
    "branding" JSONB,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ NOT NULL,

    CONSTRAINT "oauth_clients_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_client_secrets" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "secret_hash" VARCHAR(128) NOT NULL,
    "kid" VARCHAR(50) NOT NULL,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ,
    "revoked_at" TIMESTAMPTZ,

    CONSTRAINT "oauth_client_secrets_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_client_redirect_uris" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "uri" TEXT NOT NULL,

    CONSTRAINT "oauth_client_redirect_uris_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_client_post_logout_redirect_uris" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "uri" TEXT NOT NULL,

    CONSTRAINT "oauth_client_post_logout_redirect_uris_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_client_return_urls" (
    "id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "uri" TEXT NOT NULL,

    CONSTRAINT "oauth_client_return_urls_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_grants" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "client_id" UUID NOT NULL,
    "sso_session_handle" VARCHAR(64) NOT NULL,
    "scopes" TEXT[],
    "resources" TEXT[],
    "cnf" JSONB,
    "acr" VARCHAR(100) NOT NULL,
    "amr" TEXT[],
    "auth_time" TIMESTAMPTZ NOT NULL,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_used_at" TIMESTAMPTZ,
    "revoked_at" TIMESTAMPTZ,
    "revoked_reason" VARCHAR(64),

    CONSTRAINT "oauth_grants_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "oauth_refresh_tokens" (
    "id" UUID NOT NULL,
    "grant_id" UUID NOT NULL,
    "family_id" UUID NOT NULL,
    "token_hash" CHAR(64) NOT NULL,
    "parent_id" UUID,
    "successor_id" UUID,
    "issued_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "used_at" TIMESTAMPTZ,
    "idle_expires_at" TIMESTAMPTZ NOT NULL,
    "absolute_expires_at" TIMESTAMPTZ NOT NULL,
    "revoked_at" TIMESTAMPTZ,

    CONSTRAINT "oauth_refresh_tokens_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "signing_keys" (
    "kid" VARCHAR(64) NOT NULL,
    "alg" VARCHAR(16) NOT NULL,
    "public_jwk" JSONB NOT NULL,
    "private_key_encrypted" TEXT NOT NULL,
    "kek_kid" VARCHAR(50) NOT NULL,
    "status" "SigningKeyStatus" NOT NULL,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "activated_at" TIMESTAMPTZ,
    "retire_after" TIMESTAMPTZ,
    "retired_at" TIMESTAMPTZ,

    CONSTRAINT "signing_keys_pkey" PRIMARY KEY ("kid")
);

-- CreateIndex
CREATE UNIQUE INDEX "oauth_clients_client_id_key" ON "oauth_clients"("client_id");

-- CreateIndex
CREATE INDEX "oauth_client_secrets_client_id_idx" ON "oauth_client_secrets"("client_id");

-- CreateIndex
CREATE UNIQUE INDEX "oauth_client_redirect_uris_client_id_uri_key" ON "oauth_client_redirect_uris"("client_id", "uri");

-- CreateIndex
CREATE UNIQUE INDEX "oauth_client_post_logout_redirect_uris_client_id_uri_key" ON "oauth_client_post_logout_redirect_uris"("client_id", "uri");

-- CreateIndex
CREATE UNIQUE INDEX "oauth_client_return_urls_client_id_uri_key" ON "oauth_client_return_urls"("client_id", "uri");

-- CreateIndex
CREATE INDEX "oauth_grants_user_id_revoked_at_idx" ON "oauth_grants"("user_id", "revoked_at");

-- CreateIndex
CREATE INDEX "oauth_grants_sso_session_handle_idx" ON "oauth_grants"("sso_session_handle");

-- CreateIndex
CREATE INDEX "oauth_grants_client_id_user_id_idx" ON "oauth_grants"("client_id", "user_id");

-- CreateIndex
CREATE UNIQUE INDEX "oauth_refresh_tokens_token_hash_key" ON "oauth_refresh_tokens"("token_hash");

-- CreateIndex
CREATE INDEX "oauth_refresh_tokens_family_id_idx" ON "oauth_refresh_tokens"("family_id");

-- CreateIndex
CREATE INDEX "oauth_refresh_tokens_grant_id_idx" ON "oauth_refresh_tokens"("grant_id");

-- CreateIndex
CREATE INDEX "signing_keys_status_idx" ON "signing_keys"("status");

-- AddForeignKey
ALTER TABLE "oauth_client_secrets" ADD CONSTRAINT "oauth_client_secrets_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "oauth_client_redirect_uris" ADD CONSTRAINT "oauth_client_redirect_uris_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "oauth_client_post_logout_redirect_uris" ADD CONSTRAINT "oauth_client_post_logout_redirect_uris_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "oauth_client_return_urls" ADD CONSTRAINT "oauth_client_return_urls_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "oauth_grants" ADD CONSTRAINT "oauth_grants_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "oauth_grants" ADD CONSTRAINT "oauth_grants_client_id_fkey" FOREIGN KEY ("client_id") REFERENCES "oauth_clients"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "oauth_refresh_tokens" ADD CONSTRAINT "oauth_refresh_tokens_grant_id_fkey" FOREIGN KEY ("grant_id") REFERENCES "oauth_grants"("id") ON DELETE CASCADE ON UPDATE CASCADE;
