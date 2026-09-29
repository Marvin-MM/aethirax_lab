-- P12: OAuth/OIDC hardening. Provider tokens are no longer persisted — for
-- login-only OAuth, the access/refresh token is used in-memory during
-- callback processing and discarded. oauth_accounts becomes a pure link
-- record (provider, provider_user_id) -> user.
ALTER TABLE "oauth_accounts" DROP COLUMN "access_token";
ALTER TABLE "oauth_accounts" DROP COLUMN "refresh_token";
ALTER TABLE "oauth_accounts" DROP COLUMN "token_expires_at";
