# Aethirax webhooks and back-channel logout

This page is for engineers who build a product that receives events from Aethirax. It covers the webhook envelope and signature, the delivery contract, and OIDC Back-Channel Logout delivery. Subscriptions are created by Aethirax administrators through the Admin API.

## Event types

| Type | When | `data` |
|---|---|---|
| `user.updated` | Profile fields changed | `fields`: names of the changed fields (never their values) |
| `user.email_changed` | The primary e-mail changed, or a change was reverted | `reverted` (when applicable) |
| `user.deletion_scheduled` | The user scheduled account deletion | `hardDeleteAfter` |
| `user.deleted` | The account was permanently deleted | — |
| `user.security_lockdown` | The user reported activity they did not recognise, or an e-mail change was reverted | `cause` |
| `session.revoked` | An Aethirax SSO session ended | `sid`, `reason` |
| `grant.revoked` | Your app's grant for the user was revoked | `client_id`, `sid`, `reason` |

You only receive events about users who hold, or held, a grant for your app.

## Envelope

```json
{
  "event_id": "5f8e0c7e-2c1d-4c0a-9e4f-5b1c2d3e4f50",
  "type": "session.revoked",
  "occurred_at": "2026-09-30T12:00:00.000Z",
  "sub": "0b8f…",
  "data": { "sid": "ses_…", "reason": "user_revoked" }
}
```

`sub` is the same stable user identifier as the `sub` claim in ID and access tokens. The envelope never contains secrets, tokens or credential material.

## Verifying a delivery

Each request is a `POST` with `Content-Type: application/json` and these headers:

- `Aethirax-Event-Id`: the `event_id`.
- `Aethirax-Signature: t=<unix seconds>,kid=<key id>,v1=<hex>`, where `v1 = HMAC-SHA256(secret, t + "." + raw_body)`.

To verify a delivery:

1. Parse `t`, `kid` and `v1`.
2. Reject the request if `t` is more than 5 minutes from your clock.
3. Look up the secret for `kid`. While a secret rotation is in progress you hold two.
4. Compute the HMAC over the **raw** request body and compare it to `v1` in constant time.
5. Respond `2xx` quickly and process the event asynchronously.

## Delivery contract

- **At-least-once.** The same event can arrive more than once. Deduplicate on `event_id`, which is stable across retries.
- **No ordering guarantee.** Use `occurred_at`, and re-read state from the Account API when order matters.
- **Retries.** Any non-`2xx` response, timeout, or connection error is retried with exponential backoff (30 s, 1 min, 2 min … capped at 1 h) for up to 24 hours. The event is then dead-lettered, and administrators can see it.
- **Redirects are not followed.** A `3xx` response counts as a failure.
- **Timeouts are short** (5 s by default). Response bodies are neither read nor stored.
- **HTTPS only.** Target host names are resolved at send time, and private, loopback, link-local and other reserved addresses are refused.

## Back-channel logout

When a grant for your app is revoked, Aethirax POSTs an OIDC Back-Channel Logout Token to your registered `backchannel_logout_uri`. Grants are revoked on sign-out, sign-out everywhere, session revocation from any product, refresh-token reuse, "this wasn't me", account deletion, and administrator action.

The request is `Content-Type: application/x-www-form-urlencoded` with a single field, `logout_token=<JWT>`. The JWT has header `typ: logout+jwt` and is signed by a key in `/jwks.json` with the client's `id_token_signed_response_alg` (ES256 by default, or RS256). Its claims are `iss`, `aud` (your `client_id`), `iat`, `exp`, `jti`, `sub`, `sid` and `events`, where `events` contains `http://schemas.openid.net/event/backchannel-logout`. There is no `nonce`.

End every local session whose `sid` (or, without a `sid`, whose `sub`) matches the token, then respond `200`. Deliveries follow the same retry and dead-letter policy as webhooks. A failed delivery never blocks the revocation: the grant and its refresh tokens are already revoked when the request is sent.
