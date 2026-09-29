-- P6: password policy.
-- No force-reset on deploy. Existing passwords keep working; this flag is
-- set lazily on a user's NEXT successful login if their stored password
-- fails the new policy, and the client prompts a change at a convenient
-- time rather than blocking login.
ALTER TABLE "users" ADD COLUMN "password_upgrade_required" BOOLEAN NOT NULL DEFAULT false;
