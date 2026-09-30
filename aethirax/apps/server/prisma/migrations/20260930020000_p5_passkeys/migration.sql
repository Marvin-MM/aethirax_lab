-- Phase 5: passkeys (§9.1).
-- The webauthn MFA factor was a schema scaffold with no ceremony code, so no
-- usable credential can exist in it; any such rows are removed before the
-- enum value is dropped. Passkeys live in webauthn_credentials from now on.
DELETE FROM "user_mfa_factors" WHERE "type"::text = 'webauthn';

-- AlterEnum
BEGIN;
CREATE TYPE "MfaFactorType_new" AS ENUM ('totp');
ALTER TABLE "user_mfa_factors" ALTER COLUMN "type" TYPE "MfaFactorType_new" USING ("type"::text::"MfaFactorType_new");
ALTER TYPE "MfaFactorType" RENAME TO "MfaFactorType_old";
ALTER TYPE "MfaFactorType_new" RENAME TO "MfaFactorType";
DROP TYPE "public"."MfaFactorType_old";
COMMIT;

-- AlterTable
ALTER TABLE "user_mfa_factors" DROP COLUMN "webauthn_credential";

-- CreateTable
CREATE TABLE "webauthn_credentials" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "credential_id" VARCHAR(1400) NOT NULL,
    "public_key" BYTEA NOT NULL,
    "sign_count" BIGINT NOT NULL DEFAULT 0,
    "transports" TEXT[],
    "aaguid" VARCHAR(36),
    "backup_eligible" BOOLEAN NOT NULL DEFAULT false,
    "backup_state" BOOLEAN NOT NULL DEFAULT false,
    "device_name" VARCHAR(100) NOT NULL,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_used_at" TIMESTAMPTZ,
    "revoked_at" TIMESTAMPTZ,

    CONSTRAINT "webauthn_credentials_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "webauthn_credentials_credential_id_key" ON "webauthn_credentials"("credential_id");

-- CreateIndex
CREATE INDEX "webauthn_credentials_user_id_revoked_at_idx" ON "webauthn_credentials"("user_id", "revoked_at");

-- AddForeignKey
ALTER TABLE "webauthn_credentials" ADD CONSTRAINT "webauthn_credentials_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

