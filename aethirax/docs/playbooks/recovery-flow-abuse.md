# Playbook: recovery-flow abuse

For on-call engineers: what to do when attackers abuse Path B account recovery to take over accounts.

**Severity:** high. Path B weakens security by design (see the server README); its mitigations must hold.

## Detection signals
- A spike in `account_recovery_started` (metric `aethirax.security.recovery_starts`), the same IP or ASN starting recovery for many accounts, or many `account_recovery_verification_failed` events.
- Users reporting recovery notices they did not trigger. They cancel with the code, which shows up as `account_recovery_cancelled` with reason `cancel_code`.
- `sensitive_change_blocked` events: someone is trying to change factors during a pending recovery.

## Immediate actions
1. Recovery start is limited per IP and per address (`RATE_LIMIT_RECOVERY_START_*`). Tighten those limits, and engage `elevated_threat` so every recovery start is challenged.
2. Review pending requests: Admin API `GET /api/admin/v1/recovery-requests?status=pending_wait`. Cancel suspicious support-channel requests with `POST …/reject`, which records a note and notifies the user.
3. For an account confirmed as targeted, lock it down ("this wasn't me" effect). This also cancels the pending recovery.
4. **Never approve a support-channel request without completing the documented identity verification.** The approval note is mandatory and audited.

## Communication
- Affected users already received notices at the start, halfway and T-24 h, each with a cancellation code. Remind them through support channels to use those codes.

## Recovery and review
- Consider raising `RECOVERY_WAIT_DAYS` (maximum 7) during campaigns.
- Review how attackers passed the e-mail-control checks: were mailboxes compromised?
