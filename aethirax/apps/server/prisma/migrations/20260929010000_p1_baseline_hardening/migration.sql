-- Phase 1: baseline hardening.

-- audit_logs.user_id becomes a plain UUID (no FK to users): immutable audit
-- history must survive hard deletion of the user row. Identity is resolved
-- and pseudonymised only through audit_subject_map.
ALTER TABLE "audit_logs" DROP CONSTRAINT IF EXISTS "audit_logs_user_id_fkey";

-- Outbox lease token: every write after a claim must present the lease, so a
-- worker whose stale lease was reclaimed cannot overwrite the new outcome.
ALTER TABLE "email_outbox" ADD COLUMN "lease_id" UUID;
