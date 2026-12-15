//! OpenID Connect Authorization Code flow with PKCE (S256).
//!
//! Requires the `oidc` feature (which also enables the SSRF-safe HTTP client
//! in `sefir-security`). Discovery, JWKS retrieval, and token requests all go
//! through [`SafeHttpClient`]; no implicit flow, password grant, or unsigned
//! token is supported.
//!
//! The application is responsible for storing [`OidcLoginTransaction`] between
//! the redirect to the provider and the callback (for example in a short-lived
//! HttpOnly cookie or a server-side store keyed by `state`) and for deleting it
//! once the callback has been processed (single use).

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::Algorithm;
use jsonwebtoken::decode_header;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256, Sha384, Sha512};
use url::Url;

use sefir_core::Secret;
use sefir_security::SafeHttpClient;

use crate::crypto::{constant_time_eq, random_token, sha256};
use crate::jwt::{JwtConfig, JwtVerifier};

const DEFAULT_TRANSACTION_TTL: Duration = Duration::from_secs(600);
const DEFAULT_LEEWAY_SECS: u64 = 30;
const DEFAULT_SCOPES: [&str; 3] = ["openid", "profile", "email"];

/// The `aud` claim of an ID Token: either a single string or an array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// A single audience string.
    One(String),
    /// Multiple audience strings.
    Many(Vec<String>),
}

impl Audience {
    /// Returns all audience values.
    #[must_use]
    pub fn list(&self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value.clone()],
            Self::Many(values) => values.clone(),
        }
    }

    /// Returns `true` when `value` is present.
    #[must_use]
    pub fn contains(&self, value: &str) -> bool {
        match self {
            Self::One(candidate) => candidate == value,
            Self::Many(values) => values.iter().any(|candidate| candidate == value),
        }
    }

    /// Returns the number of audiences.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(values) => values.len(),
        }
    }

    /// Returns `true` when the audience list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Claims of a verified OIDC ID Token.
///
/// Standard OIDC claims beyond the registered set (`email`, `name`, ...) are
/// available in [`IdTokenClaims::extra`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Subject identifier at the provider.
    pub sub: String,
    /// Issuer.
    pub iss: String,
    /// Audience(s).
    pub aud: Audience,
    /// Expiration time as Unix seconds.
    pub exp: u64,
    /// Issued-at time as Unix seconds.
    pub iat: u64,
    /// Not-before time as Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    /// Replay-binding nonce.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Authorized party.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azp: Option<String>,
    /// Access-token hash (when the provider includes it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    /// Additional claims such as `email`, `name`, or `preferred_username`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Public provider endpoints discovered from the issuer metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcProviderMetadata {
    /// Issuer identifier.
    pub issuer: String,
    /// Authorization endpoint (browser redirect target).
    pub authorization_endpoint: String,
    /// Token endpoint (server-to-server code exchange).
    pub token_endpoint: String,
    /// JWKS endpoint.
    pub jwks_uri: String,
}

/// Server-side state that must survive the redirect to the provider and back.
///
/// Store it in a short-lived HttpOnly cookie or a server-side session keyed by
/// `state`; delete it when the callback is processed so it cannot be replayed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcLoginTransaction {
    /// CSRF state value that must match the callback's `state` parameter.
    pub state: String,
    /// Nonce that must match the ID Token's `nonce` claim.
    pub nonce: String,
    /// PKCE code verifier (sent only to the token endpoint).
    pub code_verifier: String,
    /// Expiry as Unix seconds.
    pub expires_at: u64,
}

impl fmt::Debug for OidcLoginTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcLoginTransaction")
            .field("state", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Result of starting a login: the browser redirect URL and the server-side
/// transaction to store until the callback.
#[derive(Debug, Clone)]
pub struct OidcAuthorization {
    /// URL to redirect the browser to.
    pub authorization_url: Url,
    /// Server-side state to persist and pass back to
    /// [`OidcClient::complete_login`].
    pub transaction: OidcLoginTransaction,
}

/// Verified OIDC login result.
#[derive(Debug, Clone, PartialEq)]
pub struct OidcIdentity {
    /// Provider subject (`sub`).
    pub subject: String,
    /// Provider issuer.
    pub issuer: String,
    /// All values from the ID Token's `aud` claim.
    pub audience: Vec<String>,
    /// Verified ID Token claims.
    pub claims: IdTokenClaims,
    /// Provider access token, wrapped in [`Secret`] for redacted formatting.
    pub access_token: Secret<String>,
    /// Token type; always `Bearer`.
    pub token_type: String,
    /// Access-token lifetime in seconds when the provider returned one.
    pub expires_in: Option<u64>,
}

/// Errors returned by the OIDC client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcError {
    /// Invalid client configuration.
    Config(String),
    /// Safe HTTP request failed (SSRF policy, DNS, TLS, connect, timeout).
    Http(String),
    /// Discovery document could not be fetched.
    Discovery(String),
    /// Discovery `issuer` does not equal the configured issuer.
    IssuerMismatch,
    /// Provider does not advertise PKCE `S256`.
    PkceNotSupported,
    /// No configured asymmetric algorithm is supported by the provider.
    NoSupportedAlgorithm,
    /// JWKS could not be fetched or loaded.
    Jwks(String),
    /// Callback `state` does not match the stored transaction.
    StateMismatch,
    /// The stored transaction expired before the callback.
    TransactionExpired,
    /// Callback `code` was empty.
    MissingCode,
    /// Token endpoint returned a non-success status.
    TokenExchangeFailed(u16),
    /// Token endpoint response was malformed or missing required fields.
    TokenResponse(String),
    /// ID Token validation failed.
    IdToken(String),
    /// ID Token `nonce` was missing or did not match the transaction.
    NonceMismatch,
    /// ID Token `at_hash` did not match the access token.
    AtHashMismatch,
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "OIDC configuration error: {message}"),
            Self::Http(message) => write!(f, "OIDC HTTP error: {message}"),
            Self::Discovery(message) => write!(f, "OIDC discovery error: {message}"),
            Self::IssuerMismatch => {
                f.write_str("OIDC discovery issuer does not match configured issuer")
            }
            Self::PkceNotSupported => f.write_str("OIDC provider does not advertise PKCE S256"),
            Self::NoSupportedAlgorithm => {
                f.write_str("no configured JWT algorithm is supported by the provider")
            }
            Self::Jwks(message) => write!(f, "OIDC JWKS error: {message}"),
            Self::StateMismatch => f.write_str("OIDC callback state does not match"),
            Self::TransactionExpired => f.write_str("OIDC login transaction expired"),
            Self::MissingCode => f.write_str("OIDC callback did not include an authorization code"),
            Self::TokenExchangeFailed(status) => {
                write!(f, "OIDC token endpoint returned HTTP {status}")
            }
            Self::TokenResponse(message) => write!(f, "invalid OIDC token response: {message}"),
            Self::IdToken(message) => write!(f, "invalid OIDC ID token: {message}"),
            Self::NonceMismatch => f.write_str("OIDC ID token nonce does not match"),
            Self::AtHashMismatch => f.write_str("OIDC at_hash does not match the access token"),
        }
    }
}

impl std::error::Error for OidcError {}

/// Builds an [`OidcClient`]; created with [`OidcClient::builder`].
pub struct OidcClientBuilder {
    issuer: Option<String>,
    client_id: Option<String>,
    client_secret: Option<Secret<String>>,
    redirect_uri: Option<String>,
    scopes: Vec<String>,
    allowed_algorithms: Vec<Algorithm>,
    leeway_secs: u64,
    transaction_ttl: Duration,
    http: Option<SafeHttpClient>,
    allow_insecure_http: bool,
}

impl Default for OidcClientBuilder {
    fn default() -> Self {
        Self {
            issuer: None,
            client_id: None,
            client_secret: None,
            redirect_uri: None,
            scopes: DEFAULT_SCOPES
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect(),
            allowed_algorithms: vec![
                Algorithm::RS256,
                Algorithm::ES256,
                Algorithm::PS256,
                Algorithm::EdDSA,
            ],
            leeway_secs: DEFAULT_LEEWAY_SECS,
            transaction_ttl: DEFAULT_TRANSACTION_TTL,
            http: None,
            allow_insecure_http: false,
        }
    }
}

impl fmt::Debug for OidcClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcClientBuilder")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("allowed_algorithms", &self.allowed_algorithms)
            .field("leeway_secs", &self.leeway_secs)
            .field("transaction_ttl", &self.transaction_ttl)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish_non_exhaustive()
    }
}

impl OidcClientBuilder {
    /// Sets the issuer identifier. Trailing slashes are removed before
    /// discovery and before comparing with the discovery document's `issuer`.
    #[must_use]
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Sets the OAuth client id.
    #[must_use]
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Sets a client secret sent as `client_secret` in the token request
    /// (`client_secret_post`). Omit it for public clients using PKCE only.
    #[must_use]
    pub fn client_secret(mut self, secret: impl Into<String>) -> Self {
        self.client_secret = Some(Secret::new(secret.into()));
        self
    }

    /// Sets the registered redirect URI. It must exactly match the value sent
    /// to the token endpoint and the provider registration.
    #[must_use]
    pub fn redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }

    /// Replaces the requested scopes. `openid` is mandatory; defaults are
    /// `openid profile email`.
    #[must_use]
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Replaces the accepted asymmetric ID-Token algorithms. The effective set
    /// is the intersection with the provider's advertised algorithms.
    #[must_use]
    pub fn allowed_algorithms<I>(mut self, algorithms: I) -> Self
    where
        I: IntoIterator<Item = Algorithm>,
    {
        self.allowed_algorithms = algorithms.into_iter().collect();
        self
    }

    /// Sets clock-skew leeway for ID-Token time claims.
    #[must_use]
    pub fn leeway_secs(mut self, seconds: u64) -> Self {
        self.leeway_secs = seconds;
        self
    }

    /// Sets how long a login transaction remains valid. Defaults to 10 minutes.
    #[must_use]
    pub fn transaction_ttl(mut self, ttl: Duration) -> Self {
        self.transaction_ttl = ttl;
        self
    }

    /// Uses a configured [`SafeHttpClient`] for discovery, JWKS, and token
    /// requests. Configure its host allowlist and limits for your provider.
    #[must_use]
    pub fn http(mut self, http: SafeHttpClient) -> Self {
        self.http = Some(http);
        self
    }

    /// Allows `http://` OIDC endpoints **for local tests and mock providers
    /// only**. Production providers must use HTTPS; leave this disabled.
    #[must_use]
    pub fn allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Discovers provider metadata, fetches JWKS, and builds the client.
    ///
    /// # Errors
    ///
    /// Returns an [`OidcError`] for invalid configuration, failed or
    /// inconsistent discovery, missing PKCE S256 support, unsupported signing
    /// algorithms, or an unusable JWKS.
    pub async fn build(self) -> Result<OidcClient, OidcError> {
        let issuer = self
            .issuer
            .ok_or_else(|| OidcError::Config("issuer is required".to_owned()))?
            .trim()
            .trim_end_matches('/')
            .to_owned();
        validate_url(&issuer, self.allow_insecure_http, false, "issuer")?;
        let client_id = self
            .client_id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| OidcError::Config("client_id is required".to_owned()))?;
        let redirect_uri = self
            .redirect_uri
            .ok_or_else(|| OidcError::Config("redirect_uri is required".to_owned()))?;
        validate_url(
            &redirect_uri,
            self.allow_insecure_http,
            true,
            "redirect_uri",
        )?;
        if !self.scopes.iter().any(|scope| scope == "openid") {
            return Err(OidcError::Config("scopes must include `openid`".to_owned()));
        }
        if self.scopes.iter().any(|scope| scope.trim().is_empty()) {
            return Err(OidcError::Config(
                "scopes must not contain empty values".to_owned(),
            ));
        }
        if self.allowed_algorithms.is_empty() {
            return Err(OidcError::Config(
                "allowed_algorithms must not be empty".to_owned(),
            ));
        }
        if self.transaction_ttl.is_zero() {
            return Err(OidcError::Config(
                "transaction_ttl must be positive".to_owned(),
            ));
        }

        let http = self.http.unwrap_or_default();
        let discovery_url = format!("{issuer}/.well-known/openid-configuration");
        let discovery = http
            .get(&discovery_url)
            .await
            .map_err(|error| OidcError::Http(format!("discovery request failed: {error}")))?;
        if !discovery.status.is_success() {
            return Err(OidcError::Discovery(format!(
                "discovery endpoint returned HTTP {}",
                discovery.status.as_u16()
            )));
        }
        let document: DiscoveryDocument = serde_json::from_slice(&discovery.body)
            .map_err(|error| OidcError::Discovery(format!("invalid discovery JSON: {error}")))?;
        if document.issuer.trim_end_matches('/') != issuer {
            return Err(OidcError::IssuerMismatch);
        }
        validate_url(
            &document.authorization_endpoint,
            self.allow_insecure_http,
            true,
            "authorization_endpoint",
        )?;
        validate_url(
            &document.token_endpoint,
            self.allow_insecure_http,
            false,
            "token_endpoint",
        )?;
        validate_url(
            &document.jwks_uri,
            self.allow_insecure_http,
            false,
            "jwks_uri",
        )?;

        let pkce_supported = document
            .code_challenge_methods_supported
            .as_ref()
            .is_some_and(|methods| methods.iter().any(|method| method == "S256"));
        if !pkce_supported {
            return Err(OidcError::PkceNotSupported);
        }

        let effective_algorithms = match &document.id_token_signing_alg_values_supported {
            Some(supported) => self
                .allowed_algorithms
                .iter()
                .copied()
                .filter(|algorithm| {
                    algorithm_name(*algorithm)
                        .is_some_and(|name| supported.iter().any(|item| item == name))
                })
                .collect::<Vec<_>>(),
            None => self.allowed_algorithms.clone(),
        };
        if effective_algorithms.is_empty() {
            return Err(OidcError::NoSupportedAlgorithm);
        }

        let jwks_response = http
            .get(&document.jwks_uri)
            .await
            .map_err(|error| OidcError::Http(format!("JWKS request failed: {error}")))?;
        if !jwks_response.status.is_success() {
            return Err(OidcError::Jwks(format!(
                "JWKS endpoint returned HTTP {}",
                jwks_response.status.as_u16()
            )));
        }
        let jwks_body = std::str::from_utf8(&jwks_response.body)
            .map_err(|_| OidcError::Jwks("JWKS response is not UTF-8".to_owned()))?;

        let jwt_config = JwtConfig::new(issuer.clone(), client_id.clone())
            .audiences([client_id.clone()])
            .allowed_algorithms(effective_algorithms.clone())
            .leeway_secs(self.leeway_secs)
            .allow_any_typ();
        let verifier = JwtVerifier::from_jwks(jwt_config, jwks_body)
            .map_err(|error| OidcError::Jwks(error.to_string()))?;

        Ok(OidcClient {
            issuer,
            client_id,
            client_secret: self.client_secret,
            redirect_uri,
            scopes: self.scopes,
            http,
            metadata: OidcProviderMetadata {
                issuer: document.issuer,
                authorization_endpoint: document.authorization_endpoint,
                token_endpoint: document.token_endpoint,
                jwks_uri: document.jwks_uri,
            },
            verifier,
            leeway_secs: self.leeway_secs,
            transaction_ttl: self.transaction_ttl,
        })
    }
}

/// OpenID Connect Authorization Code + PKCE client.
#[derive(Debug, Clone)]
pub struct OidcClient {
    issuer: String,
    client_id: String,
    client_secret: Option<Secret<String>>,
    redirect_uri: String,
    scopes: Vec<String>,
    http: SafeHttpClient,
    metadata: OidcProviderMetadata,
    verifier: JwtVerifier,
    leeway_secs: u64,
    transaction_ttl: Duration,
}

impl OidcClient {
    /// Returns a new client builder.
    #[must_use]
    pub fn builder() -> OidcClientBuilder {
        OidcClientBuilder::default()
    }

    /// Returns the discovered provider metadata.
    #[must_use]
    pub fn metadata(&self) -> &OidcProviderMetadata {
        &self.metadata
    }

    /// Returns the configured issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Starts a login: generates `state`, `nonce`, and a PKCE S256 verifier and
    /// builds the authorization URL.
    ///
    /// Store the returned transaction server-side (or in a short-lived
    /// HttpOnly cookie) until the callback.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`](crate::AuthError) if secure randomness fails.
    pub fn begin_login(&self) -> Result<OidcAuthorization, crate::AuthError> {
        self.begin_login_at(SystemTime::now())
    }

    /// Starts a login with an explicit time, useful for tests.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`](crate::AuthError) if secure randomness fails.
    pub fn begin_login_at(&self, now: SystemTime) -> Result<OidcAuthorization, crate::AuthError> {
        let state = random_token(32)?;
        let nonce = random_token(32)?;
        let code_verifier = random_token(48)?;
        let code_challenge = URL_SAFE_NO_PAD.encode(sha256(code_verifier.as_bytes()));
        let expires_at = unix_secs(now).saturating_add(self.transaction_ttl.as_secs());

        let mut url = Url::parse(&self.metadata.authorization_endpoint)
            .map_err(|_| crate::AuthError::Config("invalid authorization endpoint".to_owned()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &self.scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(OidcAuthorization {
            authorization_url: url,
            transaction: OidcLoginTransaction {
                state,
                nonce,
                code_verifier,
                expires_at,
            },
        })
    }

    /// Re-fetches JWKS from the provider and atomically replaces the
    /// verification keys. Call this when rotating keys or on unknown `kid`.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Http`] or [`OidcError::Jwks`] when the fetch or
    /// key parsing fails; existing keys remain active on failure.
    pub async fn refresh_jwks(&self) -> Result<(), OidcError> {
        let response = self
            .http
            .get(&self.metadata.jwks_uri)
            .await
            .map_err(|error| OidcError::Http(format!("JWKS request failed: {error}")))?;
        if !response.status.is_success() {
            return Err(OidcError::Jwks(format!(
                "JWKS endpoint returned HTTP {}",
                response.status.as_u16()
            )));
        }
        let body = std::str::from_utf8(&response.body)
            .map_err(|_| OidcError::Jwks("JWKS response is not UTF-8".to_owned()))?;
        self.verifier
            .refresh(body)
            .map_err(|error| OidcError::Jwks(error.to_string()))
    }

    /// Completes a login by validating `state` and the transaction, exchanging
    /// the code (with PKCE), and verifying the ID Token.
    ///
    /// The caller must delete the stored transaction after calling this,
    /// whether it succeeds or fails.
    ///
    /// # Errors
    ///
    /// Returns an [`OidcError`] for state/expiry problems, token endpoint
    /// rejection, or ID-Token validation failures.
    pub async fn complete_login(
        &self,
        code: &str,
        state: &str,
        transaction: &OidcLoginTransaction,
    ) -> Result<OidcIdentity, OidcError> {
        self.complete_login_at(SystemTime::now(), code, state, transaction)
            .await
    }

    /// Completes a login with an explicit time for transaction expiry and
    /// issued-at checks. Token expiry validation still uses the system clock.
    ///
    /// # Errors
    ///
    /// Returns an [`OidcError`] for state/expiry problems, token endpoint
    /// rejection, or ID-Token validation failures.
    pub async fn complete_login_at(
        &self,
        now: SystemTime,
        code: &str,
        state: &str,
        transaction: &OidcLoginTransaction,
    ) -> Result<OidcIdentity, OidcError> {
        if state.is_empty()
            || transaction.state.is_empty()
            || !constant_time_eq(state.as_bytes(), transaction.state.as_bytes())
        {
            return Err(OidcError::StateMismatch);
        }
        if unix_secs(now) >= transaction.expires_at {
            return Err(OidcError::TransactionExpired);
        }
        if code.trim().is_empty() {
            return Err(OidcError::MissingCode);
        }
        if transaction.nonce.is_empty() {
            return Err(OidcError::NonceMismatch);
        }

        let secret = self
            .client_secret
            .as_ref()
            .map(|secret| secret.expose_secret().as_str());
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.redirect_uri),
            ("client_id", &self.client_id),
            ("code_verifier", &transaction.code_verifier),
        ];
        if let Some(secret) = secret {
            form.push(("client_secret", secret));
        }

        let response = self
            .http
            .post_form(&self.metadata.token_endpoint, &form)
            .await
            .map_err(|error| OidcError::Http(format!("token request failed: {error}")))?;
        if !response.status.is_success() {
            return Err(OidcError::TokenExchangeFailed(response.status.as_u16()));
        }
        let token_response: TokenResponse = serde_json::from_slice(&response.body)
            .map_err(|error| OidcError::TokenResponse(format!("invalid JSON: {error}")))?;
        let access_token = token_response
            .access_token
            .filter(|token| !token.is_empty())
            .ok_or_else(|| OidcError::TokenResponse("missing access_token".to_owned()))?;
        let token_type = token_response
            .token_type
            .ok_or_else(|| OidcError::TokenResponse("missing token_type".to_owned()))?;
        if !token_type.eq_ignore_ascii_case("bearer") {
            return Err(OidcError::TokenResponse(format!(
                "unsupported token_type `{token_type}`"
            )));
        }
        let id_token = token_response
            .id_token
            .filter(|token| !token.is_empty())
            .ok_or_else(|| {
                OidcError::IdToken("token response did not include id_token".to_owned())
            })?;

        let claims = match self.verifier.verify_typed::<IdTokenClaims>(&id_token) {
            Ok(claims) => claims,
            Err(error) => {
                let unknown_kid = decode_header(&id_token)
                    .ok()
                    .and_then(|header| header.kid)
                    .is_some_and(|kid| !self.verifier.contains_kid(&kid));
                if unknown_kid && self.refresh_jwks().await.is_ok() {
                    self.verifier
                        .verify_typed::<IdTokenClaims>(&id_token)
                        .map_err(|retry_error| OidcError::IdToken(retry_error.to_string()))?
                } else {
                    return Err(OidcError::IdToken(error.to_string()));
                }
            }
        };

        let nonce = claims.nonce.as_deref().ok_or(OidcError::NonceMismatch)?;
        if !constant_time_eq(nonce.as_bytes(), transaction.nonce.as_bytes()) {
            return Err(OidcError::NonceMismatch);
        }
        if claims.aud.len() > 1 {
            if claims.azp.as_deref() != Some(self.client_id.as_str()) {
                return Err(OidcError::IdToken(
                    "azp is required and must equal client_id for multiple audiences".to_owned(),
                ));
            }
        } else if claims
            .azp
            .as_deref()
            .is_some_and(|azp| azp != self.client_id)
        {
            return Err(OidcError::IdToken(
                "azp does not equal client_id".to_owned(),
            ));
        }
        if claims.sub.trim().is_empty() {
            return Err(OidcError::IdToken("subject is empty".to_owned()));
        }
        if claims.iat > unix_secs(now).saturating_add(self.leeway_secs) {
            return Err(OidcError::IdToken(
                "ID token was issued in the future".to_owned(),
            ));
        }

        if let Some(at_hash) = &claims.at_hash {
            let header =
                decode_header(&id_token).map_err(|error| OidcError::IdToken(error.to_string()))?;
            if !at_hash_matches(header.alg, &access_token, at_hash) {
                return Err(OidcError::AtHashMismatch);
            }
        }

        Ok(OidcIdentity {
            subject: claims.sub.clone(),
            issuer: claims.iss.clone(),
            audience: claims.aud.list(),
            claims,
            access_token: Secret::new(access_token),
            token_type: "Bearer".to_owned(),
            expires_in: token_response.expires_in,
        })
    }
}

#[derive(Debug, Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    id_token_signing_alg_values_supported: Option<Vec<String>>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    token_type: Option<String>,
    id_token: Option<String>,
    expires_in: Option<u64>,
}

fn validate_url(
    raw: &str,
    allow_insecure_http: bool,
    allow_query: bool,
    label: &str,
) -> Result<Url, OidcError> {
    let url = Url::parse(raw)
        .map_err(|_| OidcError::Config(format!("{label} is not a valid absolute URL")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcError::Config(format!(
            "{label} must not contain userinfo"
        )));
    }
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        _ => {
            return Err(OidcError::Config(format!(
                "{label} must use https (http is only allowed with allow_insecure_http for tests)"
            )));
        }
    }
    if url.host_str().is_none() {
        return Err(OidcError::Config(format!("{label} must have a host")));
    }
    if url.fragment().is_some() {
        return Err(OidcError::Config(format!(
            "{label} must not contain a fragment"
        )));
    }
    if !allow_query && url.query().is_some() {
        return Err(OidcError::Config(format!(
            "{label} must not contain a query string"
        )));
    }
    Ok(url)
}

fn algorithm_name(algorithm: Algorithm) -> Option<&'static str> {
    match algorithm {
        Algorithm::RS256 => Some("RS256"),
        Algorithm::RS384 => Some("RS384"),
        Algorithm::RS512 => Some("RS512"),
        Algorithm::PS256 => Some("PS256"),
        Algorithm::PS384 => Some("PS384"),
        Algorithm::PS512 => Some("PS512"),
        Algorithm::ES256 => Some("ES256"),
        Algorithm::ES384 => Some("ES384"),
        Algorithm::EdDSA => Some("EdDSA"),
        _ => None,
    }
}

fn at_hash_matches(algorithm: Algorithm, access_token: &str, at_hash: &str) -> bool {
    let digest: Vec<u8> = match algorithm {
        Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256 => {
            Sha256::digest(access_token.as_bytes()).to_vec()
        }
        Algorithm::RS384 | Algorithm::PS384 | Algorithm::ES384 => {
            Sha384::digest(access_token.as_bytes()).to_vec()
        }
        Algorithm::RS512 | Algorithm::PS512 => Sha512::digest(access_token.as_bytes()).to_vec(),
        // OIDC Core does not define at_hash for EdDSA; do not reject tokens
        // that include one, since there is no specified digest to compare.
        _ => return true,
    };
    let half = &digest[..digest.len() / 2];
    constant_time_eq(URL_SAFE_NO_PAD.encode(half).as_bytes(), at_hash.as_bytes())
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Form, State};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use http::StatusCode;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde_json::json;

    use super::*;
    use crate::jwt::test_support::{jwks, key_pair};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MockMode {
        Success,
        WrongNonce,
        MultiAudienceWithoutAzp,
        MultiAudienceWithAzp,
        TokenEndpointError,
        BadIdTokenSignature,
        BadVerifierChallenge,
    }

    struct TokenPlan {
        challenge: String,
        nonce: String,
        mode: MockMode,
    }

    #[derive(Clone)]
    struct MockState {
        base: String,
        port: u16,
        encoding_key: Arc<EncodingKey>,
        jwks: String,
        plan: Arc<Mutex<TokenPlan>>,
    }

    async fn discovery(State(state): State<MockState>) -> Json<Value> {
        Json(json!({
            "issuer": state.base,
            "authorization_endpoint": format!("{}/authorize", state.base),
            "token_endpoint": format!("{}/token", state.base),
            "jwks_uri": format!("{}/jwks", state.base),
            "id_token_signing_alg_values_supported": ["EdDSA"],
            "code_challenge_methods_supported": ["S256"],
        }))
    }

    async fn jwks_endpoint(State(state): State<MockState>) -> Response {
        (
            [(http::header::CONTENT_TYPE, "application/json")],
            state.jwks,
        )
            .into_response()
    }

    fn at_hash(access_token: &str) -> String {
        let digest = Sha256::digest(access_token.as_bytes());
        URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2])
    }

    async fn token(
        State(state): State<MockState>,
        Form(form): Form<HashMap<String, String>>,
    ) -> Response {
        let plan = state.plan.lock().expect("plan lock").clone_values();
        if plan.mode == MockMode::TokenEndpointError {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_grant"})),
            )
                .into_response();
        }
        let expected_challenge = if plan.mode == MockMode::BadVerifierChallenge {
            "different-challenge"
        } else {
            plan.challenge.as_str()
        };
        let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
        let actual_challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
        let valid = form.get("grant_type").map(String::as_str) == Some("authorization_code")
            && form.get("code").map(String::as_str) == Some("test-code")
            && form.get("client_id").map(String::as_str) == Some("client-123")
            && form.get("client_secret").map(String::as_str) == Some("top-secret")
            && form.get("redirect_uri").map(String::as_str) == Some("http://127.0.0.1/callback")
            && actual_challenge == expected_challenge;
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_grant"})),
            )
                .into_response();
        }

        let access_token = "access-token-123";
        let now = unix_secs(SystemTime::now());
        let nonce = if plan.mode == MockMode::WrongNonce {
            "wrong-nonce".to_owned()
        } else {
            plan.nonce.clone()
        };
        let mut claims = json!({
            "sub": "user-123",
            "iss": state.base,
            "aud": "client-123",
            "exp": now + 300,
            "iat": now,
            "nonce": nonce,
            "email": "alice@example.com",
        });
        match plan.mode {
            MockMode::MultiAudienceWithoutAzp => {
                claims["aud"] = json!(["client-123", "other-client"]);
            }
            MockMode::MultiAudienceWithAzp => {
                claims["aud"] = json!(["client-123", "other-client"]);
                claims["azp"] = json!("client-123");
                claims["at_hash"] = json!(at_hash(access_token));
            }
            _ => {
                claims["at_hash"] = json!(at_hash(access_token));
            }
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("JWT".to_owned());
        header.kid = Some("test-key-9".to_owned());
        let mut id_token = encode(&header, &claims, &state.encoding_key).expect("sign ID token");
        if plan.mode == MockMode::BadIdTokenSignature {
            id_token.push('x');
        }
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "id_token": id_token,
            "expires_in": 3600,
        }))
        .into_response()
    }

    impl TokenPlan {
        fn clone_values(&self) -> Self {
            Self {
                challenge: self.challenge.clone(),
                nonce: self.nonce.clone(),
                mode: self.mode,
            }
        }
    }

    struct MockProvider {
        state: MockState,
        task: tokio::task::JoinHandle<()>,
    }

    async fn spawn_provider() -> MockProvider {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock provider");
        let port = listener.local_addr().expect("address").port();
        let base = format!("http://127.0.0.1:{port}");
        let (encoding_key, jwk) = key_pair(9);
        let plan = Arc::new(Mutex::new(TokenPlan {
            challenge: String::new(),
            nonce: String::new(),
            mode: MockMode::Success,
        }));
        let state = MockState {
            base: base.clone(),
            port,
            encoding_key: Arc::new(encoding_key),
            jwks: jwks(&[jwk]),
            plan,
        };
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks_endpoint))
            .route("/token", post(token))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        MockProvider { state, task }
    }

    async fn build_client(state: &MockState) -> OidcClient {
        let http = SafeHttpClient::new()
            .allow_http(true)
            .allow_private_networks(true)
            .allow_port(state.port)
            .allowed_hosts(["127.0.0.1"])
            .timeout(Duration::from_secs(5));
        OidcClient::builder()
            .issuer(&state.base)
            .client_id("client-123")
            .client_secret("top-secret")
            .redirect_uri("http://127.0.0.1/callback")
            .allowed_algorithms([Algorithm::EdDSA])
            .http(http)
            .allow_insecure_http(true)
            .build()
            .await
            .expect("OIDC client builds")
    }

    fn plan_for(provider: &MockProvider, authorization: &OidcAuthorization, mode: MockMode) {
        let mut plan = provider.state.plan.lock().expect("plan lock");
        let params: HashMap<String, String> = authorization
            .authorization_url
            .query_pairs()
            .into_owned()
            .collect();
        plan.challenge = params["code_challenge"].clone();
        plan.nonce = authorization.transaction.nonce.clone();
        plan.mode = mode;
    }

    #[tokio::test]
    async fn discovery_authorization_code_pkce_and_id_token_verification_succeed() {
        let provider = spawn_provider().await;
        let client = build_client(&provider.state).await;

        assert_eq!(client.metadata().issuer, provider.state.base);
        assert_eq!(
            client.metadata().token_endpoint,
            format!("{}/token", provider.state.base)
        );

        let authorization = client.begin_login().expect("begin login");
        let params: HashMap<String, String> = authorization
            .authorization_url
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["client_id"], "client-123");
        assert_eq!(params["redirect_uri"], "http://127.0.0.1/callback");
        assert_eq!(params["scope"], "openid profile email");
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["state"], authorization.transaction.state);
        assert_eq!(params["nonce"], authorization.transaction.nonce);
        let expected_challenge =
            URL_SAFE_NO_PAD.encode(sha256(authorization.transaction.code_verifier.as_bytes()));
        assert_eq!(params["code_challenge"], expected_challenge);
        assert!(authorization.transaction.code_verifier.len() >= 43);

        // Secret-bearing transaction fields are redacted in Debug output.
        let debug = format!("{:?}", authorization.transaction);
        assert!(!debug.contains(&authorization.transaction.nonce));
        assert!(!debug.contains(&authorization.transaction.code_verifier));
        assert!(!debug.contains(&authorization.transaction.state));

        plan_for(&provider, &authorization, MockMode::Success);
        let identity = client
            .complete_login(
                "test-code",
                &authorization.transaction.state,
                &authorization.transaction,
            )
            .await
            .expect("login completes");
        assert_eq!(identity.subject, "user-123");
        assert_eq!(identity.issuer, provider.state.base);
        assert_eq!(identity.audience, vec!["client-123".to_owned()]);
        assert_eq!(identity.token_type, "Bearer");
        assert_eq!(identity.expires_in, Some(3600));
        assert_eq!(
            identity.claims.extra.get("email").and_then(Value::as_str),
            Some("alice@example.com")
        );
        assert!(!format!("{identity:?}").contains("access-token-123"));

        provider.task.abort();
    }

    #[tokio::test]
    async fn state_expiry_and_missing_code_are_rejected_before_token_exchange() {
        let provider = spawn_provider().await;
        let client = build_client(&provider.state).await;
        let authorization = client.begin_login().expect("begin login");
        plan_for(&provider, &authorization, MockMode::Success);

        assert_eq!(
            client
                .complete_login("test-code", "wrong-state", &authorization.transaction)
                .await,
            Err(OidcError::StateMismatch)
        );
        assert_eq!(
            client
                .complete_login(
                    "",
                    &authorization.transaction.state,
                    &authorization.transaction
                )
                .await,
            Err(OidcError::MissingCode)
        );
        let expired = client
            .begin_login_at(SystemTime::now() - Duration::from_secs(3600))
            .expect("begin login");
        assert_eq!(
            client
                .complete_login(
                    "test-code",
                    &expired.transaction.state,
                    &expired.transaction
                )
                .await,
            Err(OidcError::TransactionExpired)
        );
        provider.task.abort();
    }

    #[tokio::test]
    async fn nonce_at_hash_azp_and_signature_failures_are_rejected() {
        let provider = spawn_provider().await;
        let client = build_client(&provider.state).await;

        for (mode, expected) in [
            (MockMode::WrongNonce, "nonce"),
            (MockMode::MultiAudienceWithoutAzp, "azp"),
            (MockMode::BadIdTokenSignature, "ID token"),
        ] {
            let authorization = client.begin_login().expect("begin login");
            plan_for(&provider, &authorization, mode);
            let result = client
                .complete_login(
                    "test-code",
                    &authorization.transaction.state,
                    &authorization.transaction,
                )
                .await;
            match (mode, result) {
                (MockMode::WrongNonce, Err(OidcError::NonceMismatch)) => {}
                (MockMode::MultiAudienceWithoutAzp, Err(OidcError::IdToken(message)))
                    if message.contains("azp") => {}
                (MockMode::BadIdTokenSignature, Err(OidcError::IdToken(_))) => {}
                (_, other) => {
                    panic!("unexpected result for {mode:?} (expected {expected}): {other:?}")
                }
            }
        }

        // Multiple audiences with a matching azp are accepted.
        let authorization = client.begin_login().expect("begin login");
        plan_for(&provider, &authorization, MockMode::MultiAudienceWithAzp);
        let identity = client
            .complete_login(
                "test-code",
                &authorization.transaction.state,
                &authorization.transaction,
            )
            .await
            .expect("multi-audience token with azp");
        assert_eq!(
            identity.audience,
            vec!["client-123".to_owned(), "other-client".to_owned()]
        );
        provider.task.abort();
    }

    #[test]
    fn at_hash_is_checked_for_hash_based_signature_algorithms() {
        let token = "access-token-123";
        let good = at_hash(token);
        assert!(at_hash_matches(Algorithm::RS256, token, &good));
        assert!(!at_hash_matches(Algorithm::PS384, token, &good));
        assert!(!at_hash_matches(
            Algorithm::RS256,
            token,
            "AAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!at_hash_matches(
            Algorithm::ES256,
            "other-access-token",
            &good
        ));
        // OIDC does not define at_hash for EdDSA; such tokens are not rejected
        // solely for carrying one.
        assert!(at_hash_matches(Algorithm::EdDSA, token, "unchecked"));
    }

    #[tokio::test]
    async fn token_endpoint_errors_and_bad_pkce_verifier_are_rejected() {
        let provider = spawn_provider().await;
        let client = build_client(&provider.state).await;

        let authorization = client.begin_login().expect("begin login");
        plan_for(&provider, &authorization, MockMode::TokenEndpointError);
        assert_eq!(
            client
                .complete_login(
                    "test-code",
                    &authorization.transaction.state,
                    &authorization.transaction
                )
                .await,
            Err(OidcError::TokenExchangeFailed(400))
        );

        let authorization = client.begin_login().expect("begin login");
        plan_for(&provider, &authorization, MockMode::BadVerifierChallenge);
        assert_eq!(
            client
                .complete_login(
                    "test-code",
                    &authorization.transaction.state,
                    &authorization.transaction
                )
                .await,
            Err(OidcError::TokenExchangeFailed(400))
        );
        provider.task.abort();
    }
}
