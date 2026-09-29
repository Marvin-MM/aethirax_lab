-- Auth-level RBAC is additive: existing users remain valid and resolve to the
-- seeded `user` role until startup reconciliation assigns an explicit role.
CREATE TABLE "roles" (
  "id" UUID NOT NULL,
  "name" TEXT NOT NULL,
  "description" TEXT,
  "is_system" BOOLEAN NOT NULL DEFAULT false,
  "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "roles_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "roles_name_key" ON "roles"("name");

CREATE TABLE "permissions" (
  "id" UUID NOT NULL,
  "key" TEXT NOT NULL,
  "description" TEXT,
  "category" TEXT,
  "is_system" BOOLEAN NOT NULL DEFAULT false,
  "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "permissions_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "permissions_key_key" ON "permissions"("key");

CREATE TABLE "role_permissions" (
  "role_id" UUID NOT NULL,
  "permission_id" UUID NOT NULL,
  CONSTRAINT "role_permissions_pkey" PRIMARY KEY ("role_id", "permission_id"),
  CONSTRAINT "role_permissions_role_id_fkey" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE CASCADE,
  CONSTRAINT "role_permissions_permission_id_fkey" FOREIGN KEY ("permission_id") REFERENCES "permissions"("id") ON DELETE CASCADE
);
CREATE INDEX "role_permissions_permission_id_idx" ON "role_permissions"("permission_id");

ALTER TABLE "users" ADD COLUMN "role_id" UUID;
CREATE INDEX "users_role_id_idx" ON "users"("role_id");
ALTER TABLE "users" ADD CONSTRAINT "users_role_id_fkey" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE SET NULL;

ALTER TYPE "AuditEventType" ADD VALUE IF NOT EXISTS 'admin_role_created';
ALTER TYPE "AuditEventType" ADD VALUE IF NOT EXISTS 'admin_role_updated';
ALTER TYPE "AuditEventType" ADD VALUE IF NOT EXISTS 'admin_role_deleted';
ALTER TYPE "AuditEventType" ADD VALUE IF NOT EXISTS 'admin_user_role_changed';
ALTER TYPE "AuditEventType" ADD VALUE IF NOT EXISTS 'admin_user_status_changed';

ALTER TABLE "email_outbox" ADD COLUMN "locked_at" TIMESTAMPTZ;
ALTER TABLE "email_outbox" ADD COLUMN "provider_message_id" VARCHAR(255);
CREATE INDEX "email_outbox_processing_lease_idx" ON "email_outbox"("status", "locked_at");

CREATE TABLE "email_delivery_events" (
  "id" UUID NOT NULL,
  "provider_event_id" VARCHAR(255) NOT NULL,
  "provider_message_id" VARCHAR(255),
  "event_type" VARCHAR(100) NOT NULL,
  "occurred_at" TIMESTAMPTZ NOT NULL,
  "metadata" JSONB,
  "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "email_delivery_events_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "email_delivery_events_provider_event_id_key" ON "email_delivery_events"("provider_event_id");
CREATE INDEX "email_delivery_events_provider_message_id_event_type_idx" ON "email_delivery_events"("provider_message_id", "event_type");
