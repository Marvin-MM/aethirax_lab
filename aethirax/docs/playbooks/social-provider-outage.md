# Playbook: social provider outage

For on-call engineers: what to do when Google or GitHub sign-in fails.

**Severity:** medium.

## Detection signals
- Spikes in `OAUTH_PROVIDER_ERROR`, or callback failures for one provider.
- Provider status pages.

## Immediate actions
1. Engage the `social:<provider>` kill switch (Admin API `PUT /api/admin/v1/kill-switches/social:google`). The hosted sign-in hides the button and the legacy endpoints return a clear 503.
2. Users with a password or passkey can still sign in. Social-only accounts can use Path A (password reset by e-mail code) to set a password.

## Communication
- Status page notice naming the affected provider and the alternative sign-in methods.

## Recovery
- When the provider is healthy, release the switch and watch the error rate.

## Review
- Encourage passkey enrolment, to reduce dependence on social sign-in.
