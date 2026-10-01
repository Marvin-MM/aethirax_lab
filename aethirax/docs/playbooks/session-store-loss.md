# Playbook: Redis session-store loss

For on-call engineers: what to do when the Redis that holds Aethirax sessions fails or loses data.

**Severity:** high. SSO sessions, interactions, authorization codes, rate-limit counters and kill-switch caches live in Redis.

## Detection signals
- The Redis circuit breaker is OPEN (`/health/status`, the `[CircuitBreaker] redis OPENED` log line). Requests fail closed with 503 `AUTH_SESSION_STORE_UNAVAILABLE`.
- A sudden drop in active sessions, or users reporting being signed out everywhere after a Redis restart without AOF.
- Redis `evicted_keys` greater than 0. This should never happen: `maxmemory-policy noeviction` is required.

## Immediate actions
1. **Never** bypass the breaker or add a fallback that accepts sessions without Redis. Session revocation depends on Redis, so a fallback would silently defeat it.
2. Restore Redis service: fail over to the replica, or restart with the AOF intact.
3. If data was lost:
   - Every SSO session is gone and users must sign in again. Refresh tokens are in PostgreSQL and **keep working**, so products stay signed in through refresh.
   - In-flight authorization codes and interactions are gone, and users retry.
   - The `user_session_version` counters re-seed from their durable PostgreSQL copy on the next miss, so revoke-all stays effective.
   - Rate-limit counters reset. Consider engaging the `elevated_threat` kill switch for an hour.

## Communication
- Status page: "You may need to sign in again."
- Product teams: refresh tokens are unaffected; expect a burst of sign-ins.

## Recovery
- Confirm the breaker is CLOSED, sessions are being created, and `evicted_keys` is 0.
- Check memory headroom and that `noeviction` and AOF are still set.

## Review
- Root cause: memory, failover, persistence.
- Whether a Redis HA topology is in place as required (see operations.md).
