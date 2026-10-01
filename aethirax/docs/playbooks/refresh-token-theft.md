# Playbook: refresh-token theft wave

For on-call engineers: what to do when many refresh-token reuse alerts arrive at once.

**Severity:** high.

## Detection signals
- A spike in `security.refresh_token_reuse` critical events (metric `aethirax.security.refresh_token_reuse`), especially concentrated on one client.
- Users reporting "Suspicious sign-in activity blocked" e-mails.

## Immediate actions
1. **Identify the client.** The audit metadata `clientId` shows where reuse is concentrated. A single client usually means token storage in that product leaked: its database, logs or a bug that sends tokens to the browser.
2. **Contain** at that client:
   - engage the `client:<client_id>` kill switch (authorize and token both return `temporarily_unavailable`), or
   - revoke all of its grants by rotating its secret and disabling it (Admin API).
3. Every detected reuse has already revoked that family and grant automatically and sent back-channel logout. No per-user action is needed for those.
4. If theft is spread across clients, suspect the users' devices or a phishing kit. Consider engaging `elevated_threat`.

## Communication
- The owning product team, with the evidence; users are already notified per event.

## Recovery
- The product fixes its token storage (server-side, encrypted, never in logs or the browser) and rotates its client secret.
- Release the kill switch.

## Review
- Whether the product follows the integration guide (§4.5).
- Grace-window replays (`refresh_token_grace_replay`) by client, to tell retries apart from theft.
