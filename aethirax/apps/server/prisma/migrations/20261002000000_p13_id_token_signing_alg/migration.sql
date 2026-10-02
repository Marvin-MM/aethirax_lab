-- OIDC Core §15.1: RS256 is mandatory to implement for ID tokens. Each
-- client chooses the JWS algorithm of its ID and logout tokens; signing keys
-- already record their algorithm (one active key per algorithm).
ALTER TABLE "oauth_clients"
  ADD COLUMN "id_token_signed_response_alg" VARCHAR(16) NOT NULL DEFAULT 'ES256';

ALTER TABLE "oauth_clients"
  ADD CONSTRAINT "oauth_clients_id_token_signed_response_alg_check"
  CHECK ("id_token_signed_response_alg" IN ('ES256', 'RS256'));

ALTER TABLE "signing_keys"
  ADD CONSTRAINT "signing_keys_alg_check" CHECK ("alg" IN ('ES256', 'RS256'));
