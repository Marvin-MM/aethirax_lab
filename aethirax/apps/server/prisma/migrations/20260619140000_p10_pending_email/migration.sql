-- P10: pending email/phone change flows.
ALTER TABLE "users" ADD COLUMN "pending_email" TEXT;

ALTER TYPE "VerificationType" ADD VALUE 'email_change';
