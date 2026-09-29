-- P7: OTP tightening — HMAC-SHA256 storage, supersede-on-regen, attempt
-- tracking already persists across regeneration (Redis-side, no schema
-- change needed for that part).

CREATE TYPE "OtpHashAlgorithm" AS ENUM ('hmac_sha256', 'argon2id');

-- Every row that exists BEFORE this migration was hashed with Argon2id —
-- backfill them as such by adding the column with that as the literal
-- default (Postgres applies it to all existing rows), then flip the
-- default so every INSERT from this point on defaults to hmac_sha256.
ALTER TABLE "email_verifications"
  ADD COLUMN "otp_hash_algorithm" "OtpHashAlgorithm" NOT NULL DEFAULT 'argon2id',
  ADD COLUMN "otp_secret_kid" VARCHAR(50) NOT NULL DEFAULT 'v1',
  ADD COLUMN "superseded_at" TIMESTAMPTZ;
ALTER TABLE "email_verifications" ALTER COLUMN "otp_hash_algorithm" SET DEFAULT 'hmac_sha256';

ALTER TABLE "phone_verifications"
  ADD COLUMN "otp_hash_algorithm" "OtpHashAlgorithm" NOT NULL DEFAULT 'argon2id',
  ADD COLUMN "otp_secret_kid" VARCHAR(50) NOT NULL DEFAULT 'v1',
  ADD COLUMN "superseded_at" TIMESTAMPTZ;
ALTER TABLE "phone_verifications" ALTER COLUMN "otp_hash_algorithm" SET DEFAULT 'hmac_sha256';
