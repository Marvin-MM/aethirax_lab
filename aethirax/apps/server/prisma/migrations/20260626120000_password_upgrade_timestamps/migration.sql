-- Add rollout metadata for legacy passwords that no longer meet the
-- current policy. Nullable and additive so existing users are preserved.
ALTER TABLE "users"
  ADD COLUMN "password_upgrade_required_at" TIMESTAMPTZ,
  ADD COLUMN "password_upgrade_grace_expires_at" TIMESTAMPTZ;

