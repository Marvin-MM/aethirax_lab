-- P11: MFA (TOTP + recovery codes + step-up). WebAuthn is schema-scaffolded
-- only — see MfaFactorType.webauthn; no ceremony code exists yet.

CREATE TYPE "MfaFactorType" AS ENUM ('totp', 'webauthn');
CREATE TYPE "MfaFactorStatus" AS ENUM ('pending', 'active', 'revoked');

ALTER TABLE "users" ADD COLUMN "mfa_enabled" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE "user_mfa_factors" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "type" "MfaFactorType" NOT NULL,
    "status" "MfaFactorStatus" NOT NULL DEFAULT 'pending',
    "secret_encrypted" TEXT,
    "webauthn_credential" JSONB,
    "label" VARCHAR(100),
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "activated_at" TIMESTAMPTZ,
    "expires_at" TIMESTAMPTZ,
    "last_used_at" TIMESTAMPTZ,

    CONSTRAINT "user_mfa_factors_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "user_mfa_factors_user_id_status_idx" ON "user_mfa_factors"("user_id", "status");

ALTER TABLE "user_mfa_factors" ADD CONSTRAINT "user_mfa_factors_user_id_fkey"
  FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "user_recovery_codes" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "code_hash" TEXT NOT NULL,
    "code_kid" VARCHAR(50) NOT NULL DEFAULT 'v1',
    "used_at" TIMESTAMPTZ,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "user_recovery_codes_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "user_recovery_codes_user_id_used_at_idx" ON "user_recovery_codes"("user_id", "used_at");

ALTER TABLE "user_recovery_codes" ADD CONSTRAINT "user_recovery_codes_user_id_fkey"
  FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;
