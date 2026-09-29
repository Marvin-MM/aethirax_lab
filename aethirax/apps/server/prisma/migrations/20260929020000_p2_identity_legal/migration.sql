-- Phase 2: identity model, recovery e-mail, legal documents.
-- CreateEnum
CREATE TYPE "UserStatus" AS ENUM ('active', 'deletion_scheduled');

-- CreateEnum
CREATE TYPE "LegalDocumentType" AS ENUM ('terms_of_service', 'privacy_policy');

-- AlterEnum
ALTER TYPE "VerificationType" ADD VALUE 'recovery_email';

-- AlterTable: audit event types become a string column (validated in code
-- against the AuditEventType constant) so adding event types never needs an
-- enum migration. Converted IN PLACE (no drop/re-add): existing rows keep
-- their values and the (event_type, created_at) index is rebuilt by Postgres.
ALTER TABLE "audit_logs" ALTER COLUMN "event_type" TYPE VARCHAR(64) USING "event_type"::text;

-- AlterTable
ALTER TABLE "users" ADD COLUMN     "credential_reset_required" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "deletion_scheduled_at" TIMESTAMPTZ,
ADD COLUMN     "hard_delete_after" TIMESTAMPTZ,
ADD COLUMN     "is_staff_admin" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "password_changed_at" TIMESTAMPTZ,
ADD COLUMN     "password_requires_second_factor" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "status" "UserStatus" NOT NULL DEFAULT 'active';

-- DropEnum
DROP TYPE "AuditEventType";

-- CreateTable
CREATE TABLE "user_recovery_emails" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "email" TEXT,
    "verified_at" TIMESTAMPTZ,
    "pending_email" TEXT,
    "pending_requested_at" TIMESTAMPTZ,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ NOT NULL,

    CONSTRAINT "user_recovery_emails_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "legal_documents" (
    "id" UUID NOT NULL,
    "type" "LegalDocumentType" NOT NULL,
    "version" VARCHAR(50) NOT NULL,
    "is_material_change" BOOLEAN NOT NULL,
    "content_url" TEXT NOT NULL,
    "content_sha256" CHAR(64) NOT NULL,
    "published_at" TIMESTAMPTZ NOT NULL,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "legal_documents_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "terms_acceptances" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "document_id" UUID NOT NULL,
    "accepted_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "ip_address" TEXT NOT NULL,
    "user_agent" TEXT NOT NULL,

    CONSTRAINT "terms_acceptances_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "user_recovery_emails_user_id_key" ON "user_recovery_emails"("user_id");

-- CreateIndex
CREATE INDEX "legal_documents_type_published_at_idx" ON "legal_documents"("type", "published_at" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "legal_documents_type_version_key" ON "legal_documents"("type", "version");

-- CreateIndex
CREATE INDEX "terms_acceptances_user_id_document_id_idx" ON "terms_acceptances"("user_id", "document_id");

-- AddForeignKey
ALTER TABLE "user_recovery_emails" ADD CONSTRAINT "user_recovery_emails_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "terms_acceptances" ADD CONSTRAINT "terms_acceptances_document_id_fkey" FOREIGN KEY ("document_id") REFERENCES "legal_documents"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- terms_acceptances is append-only legal proof (retained after account
-- deletion; user_id has no FK). One generic trigger function for every
-- append-only table, naming the table in the error.
CREATE OR REPLACE FUNCTION prevent_append_only_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION '% is append-only: % is not permitted', TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER terms_acceptances_no_mutation
  BEFORE UPDATE OR DELETE ON "terms_acceptances"
  FOR EACH ROW EXECUTE FUNCTION prevent_append_only_mutation();

CREATE TRIGGER terms_acceptances_no_truncate
  BEFORE TRUNCATE ON "terms_acceptances"
  FOR EACH STATEMENT EXECUTE FUNCTION prevent_append_only_mutation();
