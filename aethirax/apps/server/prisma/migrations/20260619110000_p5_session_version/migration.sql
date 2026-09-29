-- P5: session hardening.
-- Durable copy of the per-user session-version counter. Redis is
-- authoritative on the validation hot path; this column exists only so a
-- cold-started Redis instance can be re-seeded with the last known value
-- (see RedisSessionStore.seedUserSessionVersion).
ALTER TABLE "users" ADD COLUMN "session_version" INTEGER NOT NULL DEFAULT 0;
