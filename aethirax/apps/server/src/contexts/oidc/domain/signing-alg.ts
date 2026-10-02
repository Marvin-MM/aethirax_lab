/**
 * JWS algorithms with their own signing key lifecycle (§8.9).
 *
 * ES256 signs access tokens and, by default, ID and logout tokens. RS256 is
 * mandatory to implement for ID tokens (OIDC Core §15.1); a client registered
 * with `id_token_signed_response_alg = RS256` gets RS256 ID and logout tokens.
 */
export const SIGNING_ALGS = ['ES256', 'RS256'] as const;
export type SigningAlg = (typeof SIGNING_ALGS)[number];

/** Algorithm for clients that do not choose one. */
export const DEFAULT_ID_TOKEN_ALG: SigningAlg = 'ES256';

export function isSigningAlg(value: string): value is SigningAlg {
  return (SIGNING_ALGS as readonly string[]).includes(value);
}
