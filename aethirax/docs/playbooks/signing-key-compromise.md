# Playbook: signing key compromise

For on-call engineers and the incident lead: what to do when an Aethirax token-signing key may be exposed.

**Severity:** critical. Whoever holds the key can mint ID and access tokens that every product accepts.

## Detection signals
- The private key (or the key-encryption key, `SIGNING_KEY_ENCRYPTION_KEY`) appears in a repository, log, ticket or backup outside its vault.
- Tokens with a valid signature but no matching grant: introspection returns `active: false` for tokens products accept.
- Unexplained access by staff or a process to the `signing_keys` table together with the KEK.

## Immediate actions (within minutes)
1. Run **emergency rotation**: Admin API `POST /api/admin/v1/signing-keys/emergency-rotate`. This needs an admin session with a fresh step-up. It:
   - retires every published key immediately;
   - activates a new key;
   - **revokes every grant**, which sends back-channel logout to every product.
2. If the KEK may be exposed, rotate it as well:
   1. Add a new key to `SIGNING_KEY_ENCRYPTION_KEY_RING` and make it current.
   2. Run emergency rotation again, so the new active key is encrypted under the new KEK.
   3. Remove the old KEK.
3. Tell product teams to purge their JWKS caches. Unknown-`kid` refetch handles this automatically, but cached copies of the old key must not be trusted.

## Communication
- Product teams: what happened, that all users are signed out, and the timeline.
- Users: only if misuse is evidenced. Follow the breach-notification duties in operations.md (Uganda DPPA 2019).

## Recovery
- Watch sign-in volume as users re-authenticate. Confirm that new tokens carry the new `kid`.
- Verify the audit chain (`POST /api/admin/v1/audit/verify-chain`).

## Review
- How the key or KEK leaked, and whether the KMS/HSM adapter (`IKeyEncryption`) should replace local keys.
- Whether the time to rotate met the target.
