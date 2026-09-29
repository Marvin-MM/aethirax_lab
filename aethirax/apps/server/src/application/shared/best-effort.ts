/**
 * Marks a promise as deliberately fire-and-forget.
 *
 * main.ts crashes the process on any unhandled promise rejection (the
 * correct posture for genuinely unexpected bugs). That makes a bare
 * `void somePromise` statement a crash vector: one transient DB/Redis
 * error on a best-effort side write (lastLoginAt, session index refresh,
 * subject-map upsert) would take the whole auth service down. Every
 * intentionally un-awaited promise must flow through this helper so its
 * rejection is contained.
 *
 * Failures are swallowed by design — callers use this ONLY for writes
 * whose loss must never affect the authentication outcome. Anything that
 * needs error visibility should be awaited (or, for audit events, go
 * through SafeAuditLogRepository, which logs failures itself).
 */
export function bestEffort(promise: Promise<unknown>): void {
  promise.catch(() => {
    // Intentionally swallowed — see module doc.
  });
}
