-- Phase 6: account lifecycle (§10): security codes, security reports, Path B
-- recovery requests, e-mail change history, known devices.
-- security_reports.user_id is a plain UUID (no FK) so reports outlive a hard delete.


-- CreateEnum
CREATE TYPE "SecurityCodePurpose" AS ENUM ('report', 'recovery_cancel');

-- CreateEnum
CREATE TYPE "SecurityReportStatus" AS ENUM ('open', 'reviewed');

-- CreateEnum
CREATE TYPE "AccountRecoveryStatus" AS ENUM ('pending_wait', 'ready', 'completed', 'cancelled', 'expired');

-- CreateEnum
CREATE TYPE "AccountRecoveryChannel" AS ENUM ('recovery_email', 'support');

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "VerificationType" ADD VALUE 'credential_reset';
ALTER TYPE "VerificationType" ADD VALUE 'account_recovery_primary';
ALTER TYPE "VerificationType" ADD VALUE 'account_recovery_secondary';
ALTER TYPE "VerificationType" ADD VALUE 'account_recovery_complete';

-- CreateTable
CREATE TABLE "security_codes" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "purpose" "SecurityCodePurpose" NOT NULL,
    "ref_id" VARCHAR(100),
    "code_hash" VARCHAR(128) NOT NULL,
    "kid" VARCHAR(50) NOT NULL,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ NOT NULL,
    "used_at" TIMESTAMPTZ,

    CONSTRAINT "security_codes_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "security_reports" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "notification_type" VARCHAR(64),
    "status" "SecurityReportStatus" NOT NULL DEFAULT 'open',
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "created_ip" VARCHAR(64) NOT NULL,
    "created_user_agent" VARCHAR(512) NOT NULL,
    "reviewed_at" TIMESTAMPTZ,
    "reviewed_by" UUID,
    "review_notes" TEXT,

    CONSTRAINT "security_reports_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "account_recovery_requests" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "status" "AccountRecoveryStatus" NOT NULL DEFAULT 'pending_wait',
    "channel" "AccountRecoveryChannel" NOT NULL,
    "requested_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "available_at" TIMESTAMPTZ NOT NULL,
    "completed_at" TIMESTAMPTZ,
    "cancelled_at" TIMESTAMPTZ,
    "cancel_reason" VARCHAR(64),
    "created_ip" VARCHAR(64) NOT NULL,
    "created_user_agent" VARCHAR(512) NOT NULL,
    "halfway_notified_at" TIMESTAMPTZ,
    "final_notified_at" TIMESTAMPTZ,

    CONSTRAINT "account_recovery_requests_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "email_change_history" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "old_email" VARCHAR(320) NOT NULL,
    "new_email" VARCHAR(320) NOT NULL,
    "changed_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revert_code_hash" VARCHAR(128) NOT NULL,
    "revert_code_kid" VARCHAR(50) NOT NULL,
    "revert_expires_at" TIMESTAMPTZ NOT NULL,
    "reverted_at" TIMESTAMPTZ,

    CONSTRAINT "email_change_history_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "user_known_devices" (
    "id" UUID NOT NULL,
    "user_id" UUID NOT NULL,
    "device_hash" VARCHAR(64) NOT NULL,
    "country" VARCHAR(2),
    "first_seen_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "last_seen_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "user_known_devices_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "security_codes_user_id_purpose_used_at_idx" ON "security_codes"("user_id", "purpose", "used_at");

-- CreateIndex
CREATE INDEX "security_codes_expires_at_idx" ON "security_codes"("expires_at");

-- CreateIndex
CREATE INDEX "security_reports_status_created_at_idx" ON "security_reports"("status", "created_at");

-- CreateIndex
CREATE INDEX "security_reports_user_id_idx" ON "security_reports"("user_id");

-- CreateIndex
CREATE INDEX "account_recovery_requests_user_id_status_idx" ON "account_recovery_requests"("user_id", "status");

-- CreateIndex
CREATE INDEX "account_recovery_requests_status_available_at_idx" ON "account_recovery_requests"("status", "available_at");

-- CreateIndex
CREATE INDEX "email_change_history_user_id_idx" ON "email_change_history"("user_id");

-- CreateIndex
CREATE INDEX "email_change_history_old_email_idx" ON "email_change_history"("old_email");

-- CreateIndex
CREATE INDEX "email_change_history_revert_expires_at_idx" ON "email_change_history"("revert_expires_at");

-- CreateIndex
CREATE UNIQUE INDEX "user_known_devices_user_id_device_hash_country_key" ON "user_known_devices"("user_id", "device_hash", "country");

-- AddForeignKey
ALTER TABLE "security_codes" ADD CONSTRAINT "security_codes_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "account_recovery_requests" ADD CONSTRAINT "account_recovery_requests_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "email_change_history" ADD CONSTRAINT "email_change_history_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "user_known_devices" ADD CONSTRAINT "user_known_devices_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

