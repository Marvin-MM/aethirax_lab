-- Phase 10: tamper-evident audit hash chain (§14.4).
--
-- entry_hash = SHA-256( audit_chain_canonical(row) || prev_hash ), hex.
-- The canonical form is a JSONB array of the row's immutable fields in a fixed
-- order (jsonb text output is deterministic; the timestamp is rendered in UTC
-- so the session time zone cannot change it). It deliberately excludes
-- anything a privacy operation touches: pseudonymisation happens only in
-- audit_subject_map, so it never breaks the chain.
--
-- Inserts are serialised with a transaction-scoped advisory lock inside the
-- trigger; `seq` is (re)assigned under that lock, so chain order == seq order
-- even when concurrent transactions drew their default sequence values in a
-- different order.

-- AlterTable
ALTER TABLE "audit_logs" ADD COLUMN     "entry_hash" VARCHAR(64) NOT NULL DEFAULT '',
ADD COLUMN     "prev_hash" VARCHAR(64) NOT NULL DEFAULT '',
ADD COLUMN     "seq" BIGSERIAL NOT NULL;

CREATE OR REPLACE FUNCTION audit_chain_canonical(r audit_logs) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT jsonb_build_array(
    r.seq,
    r.id::text,
    r.user_id::text,
    r.event_type,
    r.ip_address,
    r.user_agent,
    r.actor_type::text,
    r.service_caller_identity,
    r.request_id,
    r.severity::text,
    r.metadata,
    to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
  )::text
$$;

CREATE OR REPLACE FUNCTION audit_chain_hash(r audit_logs, prev text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT encode(sha256(convert_to(audit_chain_canonical(r) || prev, 'UTF8')), 'hex')
$$;

-- Backfill any existing rows in (created_at, id) order. UPDATE is otherwise
-- forbidden on audit_logs; the immutability trigger is paused only here.
ALTER TABLE "audit_logs" DISABLE TRIGGER audit_logs_no_mutation;
DO $$
DECLARE
  rec audit_logs;
  prev text := '';
  n bigint := 0;
BEGIN
  FOR rec IN SELECT * FROM audit_logs ORDER BY created_at, id LOOP
    n := n + 1;
    rec.seq := n;
    UPDATE audit_logs SET seq = n, prev_hash = prev, entry_hash = audit_chain_hash(rec, prev) WHERE id = rec.id;
    prev := audit_chain_hash(rec, prev);
  END LOOP;
  PERFORM setval(pg_get_serial_sequence('audit_logs', 'seq'), GREATEST(n, 1), n > 0);
END $$;
ALTER TABLE "audit_logs" ENABLE TRIGGER audit_logs_no_mutation;

-- CreateIndex
CREATE UNIQUE INDEX "audit_logs_seq_key" ON "audit_logs"("seq");

CREATE OR REPLACE FUNCTION audit_logs_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  prev text;
BEGIN
  -- 0x41756443 = 'AudC': one chain, one writer at a time (released at commit).
  PERFORM pg_advisory_xact_lock(1098212419);
  SELECT entry_hash INTO prev FROM audit_logs ORDER BY seq DESC LIMIT 1;
  NEW.seq := nextval(pg_get_serial_sequence('audit_logs', 'seq'));
  NEW.prev_hash := COALESCE(prev, '');
  NEW.entry_hash := audit_chain_hash(NEW, NEW.prev_hash);
  RETURN NEW;
END $$;

CREATE TRIGGER audit_logs_chain
  BEFORE INSERT ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION audit_logs_chain();
