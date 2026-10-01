# Playbook: Resend (e-mail) outage

For on-call engineers: what to do when Aethirax cannot deliver e-mail through Resend.

**Severity:** medium to high. Verification, reset and recovery codes and security notifications are delayed.

## Detection signals
- `outbox_events` of kind `email` piling up in `pending` with growing `attempts`, `[EmailOutboxWorker] Retrying after backoff` warnings, and the OTP hand-off p95 (docs/performance.md) rising.
- Resend status page.

## Immediate actions
1. Nothing is lost. The transactional outbox keeps every message and retries with backoff. OTP rows expire and are redacted on schedule.
2. If users hammer "resend code", enqueueing more mail that cannot be sent, consider the `otp_email` kill switch to stop new code e-mails until delivery resumes. Sign-ins that don't need codes continue.
3. Do not switch providers ad hoc. Resend is the only e-mail path (D10).

## Communication
- Status page: "Verification e-mails are delayed."

## Recovery
- When Resend recovers, the worker drains the backlog. Expired OTP e-mails are not sent; users request new codes.
- Release `otp_email` if engaged.

## Review
- Outage duration against OTP lifetime (10 min), and whether the backlog drained cleanly.
