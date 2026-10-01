# Aethirax performance

This page is for engineers who size and tune Aethirax deployments. It records the §14.8 targets, how to measure them, and the results measured so far.

## Targets (§14.8)

| Path | Target |
|---|---|
| Password sign-in, Argon2id included | p99 < 500 ms at expected peak |
| `/oauth/token` | p99 < 150 ms |
| gRPC | p99 < 100 ms |
| OTP e-mail handed to Resend | p95 < 10 s |

## How to measure

The load kit lives in `apps/server/load/`.

1. Start a server against a non-production database. Use production-like settings: Argon2 parameters, a `DB_POOL_MAX` sized to your deployment, and the rate limits lifted for the load source.
2. Seed the fixtures. The seed refuses `NODE_ENV=production` and writes the gitignored `load/.seed.json`, which holds test secrets.
   ```sh
   LOAD_USERS=200 bun run load/seed.ts
   ```
3. Run each scenario. k6 runs from the pinned `grafana/k6` v2.1.0 image on the host network, and each scenario's thresholds encode the targets above.
   ```sh
   BASE_URL=… ORIGIN=… RATE=8 ./load/run.sh login
   BASE_URL=… VUS=20 ./load/run.sh token
   GRPC_TARGET=… SERVICE_SECRET=… VUS=10 ./load/run.sh grpc
   ```
4. Measure OTP hand-off from the outbox while the load runs:
   ```sql
   SELECT percentile_cont(0.95) WITHIN GROUP (ORDER BY sent_at - created_at)
   FROM outbox_events
   WHERE kind = 'email' AND template LIKE '%otp%' AND sent_at > now() - interval '15 minutes';
   ```

**Release gate:** the suite must be re-run on staging hardware that matches production before release. The figures below come from a developer workstation and are not a capacity statement.

## Results: 2026-10-01, developer workstation

**Environment.** One Bun process (HTTP, gRPC and workers), an Intel i7-8650U (4 cores, 8 threads, 1.9 GHz), and local PostgreSQL 16 and Redis. Postgres, Redis and k6 all ran on the same machine, alongside other workloads. Measured database round trip: about 1.4 ms per read and **about 23 ms per commit** (fsync on this disk).

### Password sign-in and Argon2id tuning

| Argon2id | Single hash / verify | Rate | Sign-in p50 | Sign-in p99 | Result |
|---|---|---|---|---|---|
| 64 MiB, t=3, p=4 (default) | 295 / 124 ms | 8 /s | 163 ms | **345 ms** | target met |
| 64 MiB, t=3, p=4 | | 12 /s | 7.5 s | 16.8 s | saturated, about 8.6/s maximum |
| 46 MiB, t=1, p=1 (OWASP alternative) | 145 / 127 ms | 12 /s | 207 ms | 647 ms | target missed |
| 46 MiB, t=1, p=1 | | 20 /s | 194 ms | 937 ms | sustains about 20/s |

**Decision: keep 64 MiB, t=3, p=4.**

- It meets the p99 target up to about 8 sign-ins per second per process on this hardware. Its four lanes keep a single verification short.
- Sign-in is CPU-bound and stateless, so capacity scales horizontally. Size the deployment at about (peak sign-ins per second ÷ measured per-process capacity) processes, with headroom.
- The lighter OWASP profile more than doubles throughput, but on this hardware it misses the latency target. Use it only if staging shows the default cannot meet peak at an acceptable replica count.
- `bun run bench:argon2` guards the single-hash budget in CI.

### `/oauth/token` (refresh rotation)

| Change | Concurrency | Throughput | p50 | p99 |
|---|---|---|---|---|
| Initial (`DB_POOL_MAX=3`) | 50 | 33 /s | 1.52 s | 2.39 s |
| `DB_POOL_MAX=20` | 50 | 33 /s | 1.39 s | 2.84 s |
| Routine rotations no longer audited | 20 | 57 /s | 342 ms | **782 ms** |

**Target not met on this workstation.** Profiling one rotation on an idle server:
- Each PostgreSQL commit costs about 23 ms here.
- Prisma 7's query compiler adds 5–20 ms of CPU per query.
- The path makes client authentication (2 reads), a refresh lookup, a user lookup, and the row-locked rotation transaction.

**Change made:** routine rotations are no longer audited.
- Every audit insert is serialised by the hash-chain lock (§14.4) until commit, so one audit row per rotation put the hottest endpoint behind a global, fsync-bound lock.
- `oauth_refresh_tokens` already records every rotation: issued, used and parent.
- Reuse and grace replays are still audited at `critical` and `info`.

**Production expectations:**
- With database commits around 1–2 ms on server-class storage and a dedicated CPU per Bun process, each rotation's I/O shrinks by an order of magnitude.
- Confirm on staging. If the target is still missed, the next steps are:
  1. Cache the client and its secret hashes in Redis for a few seconds.
  2. Read the user inside the rotation transaction.
  3. Batch the grant `last_used_at` update.

### gRPC

| Method | Concurrency | Throughput (all methods) | p99 |
|---|---|---|---|
| `aethirax.identity.v1.UserDirectory/GetUser` | 10 | 400 calls/s | **75 ms**, target met |
| `auth.AuthService/ValidateSessionCookie` (legacy) | 10 | 400 calls/s | 182 ms, target missed |

`ValidateSessionCookie` also resolves the frozen legacy RBAC role and checks account state on every call (D12). At 30 concurrent callers one process reached about 580 calls/s, with p99 of 140 ms (GetUser) and 337 ms (validate).

### OTP hand-off

Not measured here: the workstation has no Resend sandbox key, and the load server ran with an invalid key so that no real mail could be sent. Measure it on staging with the query above. The outbox worker polls continuously and claims rows with SKIP LOCKED, so hand-off latency is the poll interval plus Resend's own latency.

## Known structural limits

- **Audit hash chain:** audit inserts are serialised system-wide, so audit throughput is about 1 ÷ commit latency (about 40/s on this workstation; several hundred per second on production storage). Keep high-volume, low-value events out of the audit log. Request metrics belong in OpenTelemetry.
- **Bun is single-threaded:** run one process per core (or per container) behind the load balancer. Argon2 work runs on the native thread pool, but request handling, JWT signing and Prisma's query compiler share the event loop.
