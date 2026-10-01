# Playbook: credential database leak

For the incident lead and on-call engineers: what to do when PostgreSQL contents (a dump, backup or replica) are exposed.

**Severity:** critical.

## What an attacker gets
- **Password hashes:** Argon2id, 64 MiB, t=3, p=4. These are slow to crack, but weak passwords will fall.
- **TOTP secrets:** AES-GCM under `ENCRYPTION_KEY`. Safe while that key was not also exposed.
- **Signing keys:** encrypted under the KEK.
- **Client secrets, OTPs and report codes:** HMAC-hashed with keys held outside the database.
- **Refresh tokens:** SHA-256, not usable.
- **Personal data in plaintext:** e-mail addresses, names, phone numbers, recent IPs in the audit trail.

## Detection signals
- A backup or dump found outside its storage, or database access from an unknown network.
- Unusual bulk `SELECT` activity in the database logs.

## Immediate actions
1. Contain: revoke the exposed credentials or snapshots, rotate database passwords, and close the access path.
2. If application keys may also have leaked, rotate them through their key rings: `ENCRYPTION_KEY` (TOTP), the OTP, recovery-code, report-code and client-secret HMAC keys, and the KEK. Follow the signing-key compromise playbook too.
3. Force credential resets for affected users. Run a lockdown per account (the same effect as "this wasn't me": sessions and grants revoked, `credential_reset_required`). For large populations use a scripted batch over `AccountLockdownService.lockdown`.
4. If TOTP secrets may be decryptable, require factor re-enrolment. The forced reset's factor review covers this.
5. Engage the `elevated_threat` kill switch to raise bot defences against credential stuffing.

## Communication
- Regulators and data subjects as required by the Uganda DPPA 2019 (see operations.md), and product teams.

## Recovery
- Monitor `login_failures` by ASN and lockdown reports.
- Verify the audit chain.

## Review
- Backup encryption, access controls, and detection latency.
