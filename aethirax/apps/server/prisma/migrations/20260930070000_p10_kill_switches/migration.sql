-- Phase 10: kill switches (§14.5).


-- CreateTable
CREATE TABLE "kill_switches" (
    "key" VARCHAR(150) NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "reason" VARCHAR(500),
    "updated_by" VARCHAR(100),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "kill_switches_pkey" PRIMARY KEY ("key")
);

