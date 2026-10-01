# Aethirax alerts

This page is for the on-call engineers who run Aethirax. Every `critical` audit event also produces one structured log line:

```json
{"level":50,"alert":"critical","eventType":"security.refresh_token_reuse","auditId":"…","actorType":"system","msg":"[Security] critical audit event"}
```

The line carries only the event type and audit id; details stay in `audit_logs`. Alert on `alert = "critical"` and route by `eventType`. The same events increment the OTLP metric `aethirax.security.critical_events{event_type}`.

## Critical events

| `eventType` | Meaning | First response |
|---|---|---|
| `security.refresh_token_reuse` | A refresh token was presented after it had been rotated. The family and grant are already revoked and the user has been notified. | Usually benign (a buggy client, restored backups). Investigate when the same client or IP shows several within minutes: possible token theft. |
| `oauth_grant_revoked` (critical when `metadata.reason` is `refresh_token_reuse` or `key_compromise`) | A grant was revoked for a security reason. | Correlate with the reuse event or the emergency key rotation. |
| `security.lockdown` | A user said "this wasn't me", or an e-mail change was reverted. Every session and grant is revoked and a credential reset is forced. | Review the `security_reports` row (Admin API `GET /security-reports`). Look for the same IP or ASN across several reports. |
| `security.email_change_reverted` | The previous owner undid an e-mail change. | Treat as a likely account takeover. Check the account's recent sign-ins. |
| `account_recovery_started` (critical once a request is created) | Path B recovery is in its waiting period. | Expected traffic. Alert on bursts (metric `aethirax.security.recovery_starts`). |
| `account_recovery_ready` (critical when approved through the support channel) | An administrator approved a support-channel recovery. | Confirm the approval note records the documented identity verification. |
| `security.account_recovery_completed` | Path B finished: factors wiped, everything revoked. | Expected after a ready request. Investigate any that the owner did not start. |
| `security.audit_chain_broken` | The audit hash chain failed verification. A row was altered or removed. | **Incident.** Freeze database access, preserve the database, and run Admin API `POST /audit/verify-chain` to confirm. Follow the security-incident playbook. |
| `staff_admin_granted` | A staff administrator was added. | Confirm the change was planned. |

## Metric alerts

| Metric | Suggested alert |
|---|---|
| `aethirax.security.login_failures{country,asn}` | Sharp rise overall, or concentrated in one ASN: credential stuffing. Consider engaging the `elevated_threat` kill switch. |
| `aethirax.security.logins{outcome}` | Failure ratio above its baseline for 10 minutes. |
| `aethirax.security.otp_sent{purpose}` | Sends per minute above baseline: OTP pumping. Consider the `otp_email` kill switch. |
| `aethirax.security.challenges_failed` | Sustained failures: a bot campaign. |
| `aethirax.security.reports` | More than one "this wasn't me" report per hour. |
| `aethirax.kill_switch.engaged{key}` | Any switch engaged for more than 24 hours, a reminder to release it. |
| `aethirax.legacy.calls{surface,name,caller}` | No alert. Use it to plan the removal of the legacy API. |

Dead-lettered deliveries are written as `event_delivery_dead_lettered` audit events at `warning` severity. Review them through Admin API `GET /outbox/dead-letters`.
