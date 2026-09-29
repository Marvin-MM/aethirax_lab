-- P3: Audit integrity & privacy.
-- Resolves the append-only vs pseudonymization conflict: audit_logs becomes
-- truly immutable at the DB layer; pseudonymization on user deletion/
-- deactivation happens in the separate audit_subject_map table instead.

-- AlterEnum: new audit event types (MFA, OAuth linking, email/phone change,
-- session-version bump, breach-check unavailability). Added now so later
-- priorities (P10/P11/P12) can start emitting them without a further schema
-- change.
ALTER TYPE "AuditEventType" ADD VALUE 'mfa_enabled';
ALTER TYPE "AuditEventType" ADD VALUE 'mfa_activated';
ALTER TYPE "AuditEventType" ADD VALUE 'mfa_disabled';
ALTER TYPE "AuditEventType" ADD VALUE 'mfa_verified';
ALTER TYPE "AuditEventType" ADD VALUE 'recovery_code_used';
ALTER TYPE "AuditEventType" ADD VALUE 'recovery_codes_regenerated';
ALTER TYPE "AuditEventType" ADD VALUE 'step_up_completed';
ALTER TYPE "AuditEventType" ADD VALUE 'oauth_link_added';
ALTER TYPE "AuditEventType" ADD VALUE 'oauth_link_removed';
ALTER TYPE "AuditEventType" ADD VALUE 'email_change_completed';
ALTER TYPE "AuditEventType" ADD VALUE 'phone_change_completed';
ALTER TYPE "AuditEventType" ADD VALUE 'session_version_incremented';
ALTER TYPE "AuditEventType" ADD VALUE 'password_breach_check_unavailable';

-- CreateEnum
CREATE TYPE "AuditActorType" AS ENUM ('user', 'service', 'system', 'admin');
CREATE TYPE "AuditSeverity" AS ENUM ('info', 'warning', 'critical');

-- AlterTable: new columns, all additive with safe defaults so existing rows
-- remain valid without a backfill.
ALTER TABLE "audit_logs"
  ADD COLUMN "actor_type" "AuditActorType" NOT NULL DEFAULT 'user',
  ADD COLUMN "service_caller_identity" VARCHAR(255),
  ADD COLUMN "request_id" VARCHAR(100),
  ADD COLUMN "severity" "AuditSeverity" NOT NULL DEFAULT 'info';

-- CreateTable: the only mutable record of "who" an audit row is about.
CREATE TABLE "audit_subject_map" (
    "user_id" UUID NOT NULL,
    "display_identifier" VARCHAR(255),
    "ip_last_seen" INET,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "pseudonymized_at" TIMESTAMPTZ,

    CONSTRAINT "audit_subject_map_pkey" PRIMARY KEY ("user_id")
);

-- Backfill audit_subject_map from existing users so historical audit rows
-- can still be displayed with a human-readable identifier.
INSERT INTO "audit_subject_map" ("user_id", "display_identifier", "created_at")
SELECT "id", "email", "created_at" FROM "users"
ON CONFLICT ("user_id") DO NOTHING;

-- ----------------------------------------------------------------------------
-- Append-only enforcement: UPDATE/DELETE on audit_logs are rejected at the
-- database layer. Pseudonymization on user deletion must go through
-- audit_subject_map, never through this table.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_logs_no_mutation
  BEFORE UPDATE OR DELETE ON "audit_logs"
  FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
