# ADR-0008: OIDC Authorization Code + PKCE client

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

Applications need to delegate login to an OpenID Connect provider without
re-implementing OAuth 2.0/OpenID Connect protocol checks. The flow must resist
authorization-code interception, login CSRF, ID-token replay/substitution, and
SSRF through malicious or compromised provider metadata. It must also fit the
existing `SafeHttpClient` and JWT/JWKS primitives.

## Decision

`sefir-auth` provides an optional `oidc` feature (facade feature `oidc`,
which enables `auth` and the SSRF-safe HTTP client). The client implements only
the Authorization Code flow with PKCE using `S256`:

1. **Discovery.** `OidcClientBuilder::build` fetches
   `{issuer}/.well-known/openid-configuration` through `SafeHttpClient`. The
   configured issuer (trailing slash trimmed) must exactly equal the discovery
   `issuer`; endpoints must be HTTPS (unless the explicit test-only
   `allow_insecure_http(true)` is set), contain no userinfo or fragments, and
   token/JWKS endpoints must not contain query strings. The provider must
   advertise `code_challenge_methods_supported: ["S256"]`. Effective ID-token
   algorithms are the intersection of the configured asymmetric list with the
   provider's `id_token_signing_alg_values_supported` (when present).
2. **Login transaction.** `begin_login` generates 32-byte random `state` and
   `nonce` and a 48-byte base64url `code_verifier`; `code_challenge` is
   `BASE64URL(SHA-256(verifier))`. The authorization URL carries
   `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`,
   `code_challenge`, and `code_challenge_method=S256`. It returns an
   `OidcLoginTransaction` (state, nonce, verifier, expiry; default 10 minutes)
   whose `Debug` output redacts all secret-bearing fields. The application must
   persist it between redirect and callback (short-lived HttpOnly cookie or
   server-side store) and delete it after processing (single use).
3. **Callback validation.** `complete_login` checks `state` against the
   transaction in constant time, checks transaction expiry, rejects empty
   `code`/`nonce`, and only then calls the token endpoint. `state` mismatch or
   expiry fails before any network request.
4. **Token exchange.** The token request is a `SafeHttpClient::post_form`
   `application/x-www-form-urlencoded` POST containing `grant_type`, `code`,
   `redirect_uri`, `client_id`, the PKCE verifier, and (for confidential
   clients) `client_secret` (`client_secret_post`). Public clients omit the
   secret and rely on PKCE. Non-2xx responses become
   `OidcError::TokenExchangeFailed(status)`; provider error bodies are not
   surfaced or logged (they may echo input). `access_token`, `token_type`, and
   `id_token` are required; `token_type` must be `Bearer` (case-insensitive).
5. **ID Token verification.** Reuses `JwtVerifier` key handling through a
   crate-internal typed verification path that allows `aud` to be a string or
   an array. Verified checks: signature with an allowlisted asymmetric
   algorithm, matching `kid`, `iss`, `aud` contains `client_id`, `exp`, `nbf`,
   `sub`, `iat` (with leeway, future `iat` rejected), and:
   - `nonce` must be present and equal the transaction nonce in constant time;
   - if `aud` has more than one value, `azp` must equal `client_id`; if `azp`
     is present with a single audience, it must also equal `client_id`;
   - `sub` must be non-empty;
   - if `at_hash` is present, it is validated for RS/PS/ES algorithms using the
     corresponding SHA-256/384/512 half-digest. OIDC Core does not define
     `at_hash` for EdDSA, so EdDSA tokens are not rejected solely for carrying
     one; this is documented and tested.
   - Unknown `kid` triggers one `refresh_jwks()` retry (to handle provider key
     rotation) before failing; the retried JWKS replaces keys atomically. A
     failed refresh leaves existing keys untouched.
6. **Result.** `OidcIdentity` exposes subject, issuer, audience list, verified
   `IdTokenClaims` (including flattened `extra` claims), the provider access
   token wrapped in `Secret<String>`, token type, and optional `expires_in`.
   The provider refresh token, if returned, is not stored or exposed; provider
   access tokens are for app use but must not be logged.

## Alternatives considered

- **Implicit flow or resource-owner password grant.** Deprecated/unsafe;
  rejected.
- **Using `reqwest` directly for discovery/JWKS/token calls.** Reuses code but
  bypasses Sefir's SSRF controls (private IP blocking, DNS pinning, redirect
  re-validation). `SafeHttpClient::post_form` was added instead.
- **Storing OIDC transactions automatically in memory.** Hidden state and
  multi-instance inconsistencies; the application owns persistence and
  single-use deletion so it can bind the transaction to the browser.
- **Validating `aud` only as a single string.** Rejected because OIDC allows
  array audiences; azp rules are enforced instead.

## Consequences

- The `oidc` feature is optional (not in default features) and pulls
  `SafeHttpClient`/reqwest; default builds stay lighter.
- The app must implement the login transaction store/cookie and callback route
  handling (including provider `error` query parameters); the client covers
  protocol state, PKCE, token exchange, and ID-token validation.
- Provider refresh tokens and back-channel logout are not handled yet; app
  sessions/refresh rotation remain separate from provider tokens.
- `allow_insecure_http(true)` and `SafeHttpClient::allow_private_networks(true)`
  exist for local mock providers/tests and must never be enabled for a
  production provider.
- Tests use a local mock OIDC provider over HTTP with a deterministic test
  Ed25519 key (generated from a public test seed); they cover happy path,
  state/expiry/missing code, nonce/azp/signature failures, at_hash helper,
  token endpoint errors, and PKCE verifier mismatch. Live-provider integration
  tests and discovery failure cases remain future work.
