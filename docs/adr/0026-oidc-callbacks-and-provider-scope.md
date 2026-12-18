# ADR-0026: OIDC callback helpers, fixture matrix, and provider refresh/logout scope

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

The OIDC client implemented Authorization Code + PKCE and mock-provider tests
for EdDSA only. Applications had to write callback query parsing and
single-use transaction storage themselves, and there was no RSA/EC, discovery
error, clock-skew, or callback/error fixture coverage. Provider refresh tokens
and back-channel logout had no design decision.

## Decision

- Add `parse_oidc_callback` returning `OidcCallback::Success { code, state }`
  or `OidcCallback::ProviderError { error, description, state }`; duplicate
  security parameters, empty values, and code+error mixtures are rejected.
- Add async `OidcTransactionStore` and bounded `MemoryOidcTransactionStore`;
  `take` atomically removes by state and filters expiry. Add
  `OidcClient::complete_callback[_at]` which consumes the transaction before
  token exchange for success callbacks and consumes it by state for provider
  error callbacks, so callbacks cannot be replayed. New `OidcError` variants:
  `Callback`, `TransactionNotFound`, `ProviderError`, `StateStore`.
- Extend the mock-provider fixture matrix:
  - RS256 (static RSA test key/JWK) and ES256 (static P-256 key/JWK) login
    verification in addition to EdDSA.
  - Discovery/JWKS failure modes: HTTP 500 discovery, malformed discovery JSON,
    issuer mismatch, missing PKCE S256, no supported asymmetric algorithm,
    HTTP 503 JWKS, and malformed JWKS.
  - Clock skew: future `iat` and recently expired `exp` accepted within
    configured leeway and rejected beyond it.
  - Callback parser and transaction-store tests covering success, provider
    error, duplicate/malformed parameters, replay/transaction reuse, expiry,
    capacity, and duplicate state.
- Add an `#[ignore]` live-provider discovery/JWKS/authorization-URL smoke test
  gated by `SEFIR_OIDC_ISSUER`, `SEFIR_OIDC_CLIENT_ID`, and
  `SEFIR_OIDC_REDIRECT_URI`.
- **Provider refresh tokens and back-channel logout are explicitly out of scope
  for Sefir's built-in OIDC client in 0.x.** Applications that need provider
  API access handle the provider `refresh_token` in application storage and
  token calls (using `SafeHttpClient`), keeping it separate from Sefir session
  refresh tokens. Back-channel logout would require an application-owned
  endpoint that verifies the provider-signed `logout_token` (issuer/audience/
  `sid`/events/JWKS, replay protection) and revokes matching Sefir sessions;
  no framework endpoint or session-by-provider-sid index ships yet. Revisit
  after an application proves the required provider matrix.

## Consequences

- `MemoryOidcTransactionStore` is a reference for demos/tests; multi-instance
  deployments implement `OidcTransactionStore` over shared storage or a
  short-lived encrypted cookie.
- OIDC verification behavior is tested against RSA, EC, and EdDSA fixtures
  without network access. Live provider interactive login/refresh/logout
  remains manual/external evidence and is not claimed in CI.
