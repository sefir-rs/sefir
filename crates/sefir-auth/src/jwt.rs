//! Asymmetric JWT issuance and JWKS-based verification.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::crypto::random_token;
use crate::error::AuthError;

const DEFAULT_LEEWAY_SECS: u64 = 30;

/// Registered and application claims carried by Sefir JWTs.
///
/// `aud` is a single string; tokens with an array audience are rejected for
/// simplicity. Extra claims are preserved in [`TokenClaims::extra`]. `exp`,
/// `iat`, `sub`, `iss`, and `aud` are mandatory on verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenClaims {
    /// Subject identifier.
    pub sub: String,
    /// Issuer.
    pub iss: String,
    /// Intended audience (single string).
    pub aud: String,
    /// Expiration time as Unix seconds.
    pub exp: u64,
    /// Issued-at time as Unix seconds.
    pub iat: u64,
    /// Not-before time as Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    /// Token identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Roles granted by the token.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Scopes granted by the token.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Additional application claims.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl TokenClaims {
    /// Creates a claims value for `subject` with empty registered claims and
    /// no roles or scopes. Use [`JwtIssuer::issue`] to fill standard fields.
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            sub: subject.into(),
            iss: String::new(),
            aud: String::new(),
            exp: 0,
            iat: 0,
            nbf: None,
            jti: None,
            roles: Vec::new(),
            scopes: Vec::new(),
            extra: Map::new(),
        }
    }
}

/// Verification policy for incoming JWTs.
#[derive(Debug, Clone)]
pub struct JwtConfig {
    /// Expected `iss` value.
    pub issuer: String,
    /// Accepted `aud` values; the token must contain one of them.
    pub audience: Vec<String>,
    /// Algorithms accepted from token headers. Only asymmetric algorithms are
    /// supported: `RS*`, `PS*`, `ES256`, `ES384`, and `EdDSA`. HMAC (`HS*`) is
    /// rejected to avoid public-key/secret confusion.
    pub allowed_algorithms: Vec<Algorithm>,
    /// Clock skew allowance in seconds for `exp`, `nbf`, and `iat`.
    pub leeway_secs: u64,
    /// Required `typ` header, compared case-insensitively. Defaults to `JWT`.
    /// Use [`JwtConfig::allow_any_typ`] to disable the check.
    pub required_typ: Option<String>,
}

impl JwtConfig {
    /// Creates a config for `issuer` and one `audience` with `RS256` allowed,
    /// 30 seconds of leeway, and required `typ: JWT`.
    #[must_use]
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: vec![audience.into()],
            allowed_algorithms: vec![Algorithm::RS256],
            leeway_secs: DEFAULT_LEEWAY_SECS,
            required_typ: Some("JWT".to_owned()),
        }
    }

    /// Replaces the accepted audience list.
    #[must_use]
    pub fn audiences<I, S>(mut self, audiences: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.audience = audiences.into_iter().map(Into::into).collect();
        self
    }

    /// Replaces the accepted algorithm list.
    #[must_use]
    pub fn allowed_algorithms<I>(mut self, algorithms: I) -> Self
    where
        I: IntoIterator<Item = Algorithm>,
    {
        self.allowed_algorithms = algorithms.into_iter().collect();
        self
    }

    /// Sets the clock-skew leeway in seconds.
    #[must_use]
    pub fn leeway_secs(mut self, seconds: u64) -> Self {
        self.leeway_secs = seconds;
        self
    }

    /// Requires a specific `typ` header value (case-insensitive).
    #[must_use]
    pub fn require_typ(mut self, typ: impl Into<String>) -> Self {
        self.required_typ = Some(typ.into());
        self
    }

    /// Disables the `typ` header requirement. Tokens with any `typ` (or none)
    /// are accepted if every other check passes.
    #[must_use]
    pub fn allow_any_typ(mut self) -> Self {
        self.required_typ = None;
        self
    }

    fn validate(&self) -> Result<(), AuthError> {
        if self.issuer.trim().is_empty() {
            return Err(AuthError::Config("JWT issuer must not be empty".to_owned()));
        }
        if self.audience.is_empty() || self.audience.iter().any(|value| value.trim().is_empty()) {
            return Err(AuthError::Config(
                "JWT audience must contain at least one non-empty value".to_owned(),
            ));
        }
        if self.allowed_algorithms.is_empty() {
            return Err(AuthError::Config(
                "JWT allowed_algorithms must not be empty".to_owned(),
            ));
        }
        if let Some(algorithm) = self
            .allowed_algorithms
            .iter()
            .find(|algorithm| !is_supported_asymmetric(**algorithm))
        {
            return Err(AuthError::Config(format!(
                "JWT algorithm {algorithm:?} is not an allowed asymmetric algorithm"
            )));
        }
        if self
            .required_typ
            .as_ref()
            .is_some_and(|typ| typ.trim().is_empty())
        {
            return Err(AuthError::Config(
                "JWT required_typ must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Configuration for issued tokens.
#[derive(Debug, Clone)]
pub struct JwtIssuerConfig {
    /// Asymmetric signing algorithm.
    pub algorithm: Algorithm,
    /// Key id placed in the JWT header and matching a JWKS entry.
    pub kid: String,
    /// Issuer claim.
    pub issuer: String,
    /// Audience claim.
    pub audience: String,
    /// Token lifetime.
    pub ttl: Duration,
}

impl JwtIssuerConfig {
    /// Creates an issuer configuration.
    #[must_use]
    pub fn new(
        algorithm: Algorithm,
        kid: impl Into<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
        ttl: Duration,
    ) -> Self {
        Self {
            algorithm,
            kid: kid.into(),
            issuer: issuer.into(),
            audience: audience.into(),
            ttl,
        }
    }
}

/// Signs JWTs with a single asymmetric key.
pub struct JwtIssuer {
    config: JwtIssuerConfig,
    header: Header,
    encoding_key: EncodingKey,
}

impl std::fmt::Debug for JwtIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtIssuer")
            .field("algorithm", &self.config.algorithm)
            .field("kid", &self.config.kid)
            .field("issuer", &self.config.issuer)
            .field("audience", &self.config.audience)
            .field("ttl", &self.config.ttl)
            .finish_non_exhaustive()
    }
}

impl JwtIssuer {
    /// Creates an issuer. The algorithm must be asymmetric, `kid`/issuer/
    /// audience must be non-empty, and `ttl` must be positive.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid configuration.
    pub fn new(config: JwtIssuerConfig, encoding_key: EncodingKey) -> Result<Self, AuthError> {
        if !is_supported_asymmetric(config.algorithm) {
            return Err(AuthError::Config(format!(
                "JWT issuer algorithm {:?} is not an allowed asymmetric algorithm",
                config.algorithm
            )));
        }
        if config.kid.trim().is_empty() {
            return Err(AuthError::Config("JWT kid must not be empty".to_owned()));
        }
        if config.issuer.trim().is_empty() {
            return Err(AuthError::Config("JWT issuer must not be empty".to_owned()));
        }
        if config.audience.trim().is_empty() {
            return Err(AuthError::Config(
                "JWT audience must not be empty".to_owned(),
            ));
        }
        if config.ttl.is_zero() {
            return Err(AuthError::Config("JWT ttl must be positive".to_owned()));
        }
        let header = Header {
            typ: Some("JWT".to_owned()),
            alg: config.algorithm,
            kid: Some(config.kid.clone()),
            ..Header::default()
        };
        Ok(Self {
            config,
            header,
            encoding_key,
        })
    }

    /// Returns the issuer configuration.
    #[must_use]
    pub fn config(&self) -> &JwtIssuerConfig {
        &self.config
    }

    /// Issues a token for `subject` using the current system time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] if JTI generation fails or
    /// [`AuthError::Token`] if signing fails.
    pub fn issue(
        &self,
        subject: &str,
        roles: &[&str],
        scopes: &[&str],
    ) -> Result<String, AuthError> {
        self.issue_at(SystemTime::now(), subject, roles, scopes)
    }

    /// Issues a token using an explicit time, useful for tests and expiry
    /// simulation.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] if JTI generation fails or
    /// [`AuthError::Token`] if signing fails.
    pub fn issue_at(
        &self,
        now: SystemTime,
        subject: &str,
        roles: &[&str],
        scopes: &[&str],
    ) -> Result<String, AuthError> {
        let now_secs = unix_secs(now);
        let claims = TokenClaims {
            sub: subject.to_owned(),
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            exp: now_secs.saturating_add(self.config.ttl.as_secs()),
            iat: now_secs,
            nbf: Some(now_secs),
            jti: Some(random_token(16)?),
            roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            extra: Map::new(),
        };
        self.encode_claims(&claims)
    }

    /// Signs an explicit claims value with the issuer's header and key.
    ///
    /// This performs no claim validation; it exists for advanced use and tests
    /// that need to construct deliberately invalid tokens.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Token`] if signing fails.
    pub fn encode_claims(&self, claims: &TokenClaims) -> Result<String, AuthError> {
        encode(&self.header, claims, &self.encoding_key)
            .map_err(|error| AuthError::Token(error.to_string()))
    }
}

#[derive(Clone)]
struct VerifyKey {
    key: DecodingKey,
    algorithm: Algorithm,
}

/// Verifies JWTs against a pinned algorithm list and a rotatable JWKS.
///
/// Verification rules:
///
/// - the header `alg` must be in [`JwtConfig::allowed_algorithms`] and must be
///   asymmetric; HMAC and unknown algorithms are rejected;
/// - a non-empty `kid` is required and must exist in the current JWKS, with a
///   key algorithm equal to the header algorithm;
/// - embedded key headers (`jwk`, `jku`, `x5u`, `x5c`) are rejected;
/// - `typ` must match [`JwtConfig::required_typ`] when configured;
/// - `exp`, `iss`, `aud`, `sub`, and `iat` are required; `exp`/`nbf`/`iat`
///   honor the configured leeway; `iss` and `aud` must match exactly.
///
/// JWKS entries must contain `kid`, `alg`, and (if `use` is present) `use:
/// "sig"`. Unknown `kid` values are rejected rather than triggering network
/// I/O; call [`JwtVerifier::refresh`] from your JWKS fetcher, ideally using
/// `SafeHttpClient`, and retry verification if appropriate.
#[derive(Clone)]
pub struct JwtVerifier {
    config: Arc<JwtConfig>,
    keys: Arc<RwLock<HashMap<String, VerifyKey>>>,
}

impl std::fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key_count = self.keys.read().map_or(0, |keys| keys.len());
        f.debug_struct("JwtVerifier")
            .field("config", &self.config)
            .field("key_count", &key_count)
            .finish()
    }
}

impl JwtVerifier {
    /// Creates a verifier from configuration and a JWKS JSON document.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid configuration or JWKS content.
    pub fn from_jwks(config: JwtConfig, jwks_json: &str) -> Result<Self, AuthError> {
        config.validate()?;
        let keys = parse_jwks(&config, jwks_json)?;
        Ok(Self {
            config: Arc::new(config),
            keys: Arc::new(RwLock::new(keys)),
        })
    }

    /// Atomically replaces the verification keys with a new JWKS document.
    ///
    /// If parsing fails, the previous keys remain active. This is the rotation
    /// primitive: publish the new key in the JWKS (keeping old keys until the
    /// tokens they signed expire), refresh, and verify tokens until the overlap
    /// window ends.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when the JWKS is invalid; existing keys
    /// are left unchanged.
    pub fn refresh(&self, jwks_json: &str) -> Result<(), AuthError> {
        let keys = parse_jwks(&self.config, jwks_json)?;
        let mut guard = self
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = keys;
        Ok(())
    }

    /// Returns the verification configuration.
    #[must_use]
    pub fn config(&self) -> &JwtConfig {
        &self.config
    }

    #[cfg(feature = "oidc")]
    pub(crate) fn contains_kid(&self, kid: &str) -> bool {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(kid)
    }

    /// Returns the number of keys currently loaded.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Verifies a JWT and returns its claims.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Token`] for any malformed, forged, expired, or
    /// mismatched token. Callers should return a generic `401` to clients.
    pub fn verify(&self, token: &str) -> Result<TokenClaims, AuthError> {
        let claims: TokenClaims = self.verify_typed(token)?;
        if claims.sub.trim().is_empty() {
            return Err(AuthError::Token("JWT subject is empty".to_owned()));
        }
        let now_secs = unix_secs(SystemTime::now());
        if claims.iat > now_secs.saturating_add(self.config.leeway_secs) {
            return Err(AuthError::Token("JWT was issued in the future".to_owned()));
        }
        Ok(claims)
    }

    /// Shared header, key, signature, issuer, audience, and time validation for
    /// an arbitrary claims shape. Used by OIDC ID-token verification, whose
    /// `aud` claim may be a string or an array.
    pub(crate) fn verify_typed<T: DeserializeOwned>(&self, token: &str) -> Result<T, AuthError> {
        let header =
            decode_header(token).map_err(|_| AuthError::Token("invalid JWT header".to_owned()))?;
        if !self.config.allowed_algorithms.contains(&header.alg)
            || !is_supported_asymmetric(header.alg)
        {
            return Err(AuthError::Token(format!(
                "JWT algorithm {:?} is not allowed",
                header.alg
            )));
        }
        if let Some(required_typ) = &self.config.required_typ {
            let Some(typ) = header.typ.as_deref() else {
                return Err(AuthError::Token("JWT typ header is missing".to_owned()));
            };
            if !typ.eq_ignore_ascii_case(required_typ) {
                return Err(AuthError::Token("JWT typ header mismatch".to_owned()));
            }
        }
        if header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
            || header.x5c.is_some()
        {
            return Err(AuthError::Token(
                "JWT headers carrying embedded keys or key URLs are not accepted".to_owned(),
            ));
        }
        let Some(kid) = header.kid.as_deref().filter(|kid| !kid.is_empty()) else {
            return Err(AuthError::Token("JWT kid header is required".to_owned()));
        };
        let key = self
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(kid)
            .cloned()
            .ok_or_else(|| AuthError::Token("unknown JWT key id".to_owned()))?;
        if key.algorithm != header.alg {
            return Err(AuthError::Token(
                "JWT algorithm does not match key algorithm".to_owned(),
            ));
        }

        let mut validation = Validation::new(header.alg);
        validation.leeway = self.config.leeway_secs;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        let audiences: Vec<&str> = self.config.audience.iter().map(String::as_str).collect();
        validation.set_audience(&audiences);

        Ok(decode::<T>(token, &key.key, &validation)
            .map_err(|error| AuthError::Token(format!("invalid JWT: {error}")))?
            .claims)
    }
}

fn parse_jwks(
    config: &JwtConfig,
    jwks_json: &str,
) -> Result<HashMap<String, VerifyKey>, AuthError> {
    let document: Value = serde_json::from_str(jwks_json)
        .map_err(|error| AuthError::Config(format!("invalid JWKS JSON: {error}")))?;
    let entries = document
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| AuthError::Config("JWKS must contain a keys array".to_owned()))?;
    if entries.is_empty() {
        return Err(AuthError::Config("JWKS keys array is empty".to_owned()));
    }

    let mut keys = HashMap::new();
    for entry in entries {
        let Some(object) = entry.as_object() else {
            continue;
        };
        // Keys explicitly marked for encryption or non-verify operations are
        // simply not usable for signature verification and are ignored.
        if let Some(use_value) = object.get("use")
            && use_value.as_str() != Some("sig")
        {
            continue;
        }
        if let Some(ops) = object.get("key_ops") {
            let permits_verify = ops
                .as_array()
                .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some("verify")));
            if !permits_verify {
                continue;
            }
        }
        let Some(kid) = object
            .get("kid")
            .and_then(Value::as_str)
            .filter(|kid| !kid.is_empty())
        else {
            continue;
        };
        let Some(alg_value) = object.get("alg").and_then(Value::as_str) else {
            continue;
        };
        let Ok(algorithm) =
            serde_json::from_value::<Algorithm>(Value::String(alg_value.to_owned()))
        else {
            continue;
        };
        if !config.allowed_algorithms.contains(&algorithm) || !is_supported_asymmetric(algorithm) {
            continue;
        }
        let Ok(jwk) = serde_json::from_value::<Jwk>(entry.clone()) else {
            continue;
        };
        let Ok(decoding_key) = DecodingKey::from_jwk(&jwk) else {
            continue;
        };
        if keys.contains_key(kid) {
            return Err(AuthError::Config(format!(
                "JWKS contains duplicate usable kid `{kid}`"
            )));
        }
        keys.insert(
            kid.to_owned(),
            VerifyKey {
                key: decoding_key,
                algorithm,
            },
        );
    }
    if keys.is_empty() {
        return Err(AuthError::Config(
            "JWKS contains no usable signing keys (kid, alg, asymmetric allowed algorithm, use=sig required)"
                .to_owned(),
        ));
    }
    Ok(keys)
}

fn is_supported_asymmetric(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::EdDSA
    )
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Test helpers shared with other modules' unit tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    /// Builds a deterministic Ed25519 key pair for tests only.
    ///
    /// The PKCS#8 v1 wrapper (`30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20`)
    /// is the fixed ASN.1 prefix expected by `jsonwebtoken` for Ed25519 keys.
    pub(crate) fn key_pair(seed: u8) -> (EncodingKey, String) {
        let seed_bytes = [seed; 32];
        let signing = SigningKey::from_bytes(&seed_bytes);
        let public = signing.verifying_key().to_bytes();
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&seed_bytes);
        let encoding_key = EncodingKey::from_ed_der(&der);
        let jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(public),
            "kid": format!("test-key-{seed}"),
            "alg": "EdDSA",
            "use": "sig"
        });
        (encoding_key, jwk.to_string())
    }

    pub(crate) fn jwks(keys: &[String]) -> String {
        format!("{{\"keys\":[{}]}}", keys.join(","))
    }

    pub(crate) fn issuer(seed: u8, kid: &str, issuer: &str, audience: &str) -> JwtIssuer {
        let (key, _) = key_pair(seed);
        JwtIssuer::new(
            JwtIssuerConfig::new(
                Algorithm::EdDSA,
                kid,
                issuer,
                audience,
                Duration::from_secs(300),
            ),
            key,
        )
        .expect("valid issuer")
    }

    pub(crate) fn make_verifier(config: JwtConfig, jwks_document: &str) -> JwtVerifier {
        JwtVerifier::from_jwks(config, jwks_document).expect("valid verifier")
    }

    pub(crate) fn config() -> JwtConfig {
        JwtConfig::new("https://issuer.example", "sefir-api").allowed_algorithms([Algorithm::EdDSA])
    }

    pub(crate) fn manual_token(header_json: Value, claims_json: Value, signature: &str) -> String {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header_json.to_string()),
            URL_SAFE_NO_PAD.encode(claims_json.to_string()),
            signature
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    #[test]
    fn issues_and_verifies_tokens_with_pinned_claims() {
        let (_, jwk1) = key_pair(1);
        let verifier = make_verifier(config(), &jwks(&[jwk1]));
        let issuer = issuer(1, "test-key-1", "https://issuer.example", "sefir-api");
        let now = SystemTime::now();

        let token = issuer
            .issue_at(now, "user-1", &["member"], &["todos:read"])
            .expect("token issued");
        let claims = verifier.verify(&token).expect("token verifies");

        assert_eq!(claims.sub, "user-1");
        assert_eq!(claims.iss, "https://issuer.example");
        assert_eq!(claims.aud, "sefir-api");
        assert_eq!(claims.roles, vec!["member".to_owned()]);
        assert_eq!(claims.scopes, vec!["todos:read".to_owned()]);
        assert!(claims.jti.is_some());
        assert!(claims.exp >= claims.iat + 299);
        assert!(claims.exp <= claims.iat + 300);
        assert_eq!(verifier.key_count(), 1);
    }

    #[test]
    fn expired_future_and_tampered_tokens_are_rejected() {
        let (_, jwk1) = key_pair(1);
        let verifier = make_verifier(config(), &jwks(&[jwk1]));
        let issuer = issuer(1, "test-key-1", "https://issuer.example", "sefir-api");
        let now = SystemTime::now();

        let expired = issuer
            .issue_at(now - Duration::from_secs(3600), "user-1", &[], &[])
            .expect("token issued");
        assert!(verifier.verify(&expired).is_err());

        let future = issuer
            .issue_at(now + Duration::from_secs(3600), "user-1", &[], &[])
            .expect("token issued");
        assert!(verifier.verify(&future).is_err());

        let mut claims = TokenClaims::new("user-1");
        claims.iss = "https://issuer.example".to_owned();
        claims.aud = "sefir-api".to_owned();
        claims.iat = unix_secs(now);
        claims.nbf = Some(unix_secs(now) + 1000);
        claims.exp = unix_secs(now) + 2000;
        let not_yet_valid = issuer.encode_claims(&claims).expect("signed");
        assert!(verifier.verify(&not_yet_valid).is_err());

        let valid = issuer.issue("user-1", &[], &[]).expect("token issued");
        let mut parts: Vec<&str> = valid.split('.').collect();
        let payload = URL_SAFE_NO_PAD.decode(parts[1]).expect("payload decodes");
        let mut payload_json: Value = serde_json::from_slice(&payload).expect("payload JSON");
        payload_json["sub"] = json!("admin");
        parts[1] = Box::leak(
            URL_SAFE_NO_PAD
                .encode(payload_json.to_string())
                .into_boxed_str(),
        );
        let tampered = parts.join(".");
        assert!(verifier.verify(&tampered).is_err());

        let mut signature_tampered = valid.clone();
        signature_tampered.push('A');
        assert!(verifier.verify(&signature_tampered).is_err());
        assert!(verifier.verify("not.a.jwt").is_err());
    }

    #[test]
    fn issuer_audience_typ_and_kid_mismatches_are_rejected() {
        let (_, jwk1) = key_pair(1);
        let verifier = make_verifier(config(), &jwks(std::slice::from_ref(&jwk1)));
        let now = SystemTime::now();

        let wrong_issuer = issuer(1, "test-key-1", "https://evil.example", "sefir-api");
        let token = wrong_issuer
            .issue_at(now, "user-1", &[], &[])
            .expect("token");
        assert!(verifier.verify(&token).is_err());

        let wrong_audience = issuer(1, "test-key-1", "https://issuer.example", "other-api");
        let token = wrong_audience
            .issue_at(now, "user-1", &[], &[])
            .expect("token");
        assert!(verifier.verify(&token).is_err());

        let unknown_kid = issuer(1, "rotated-unknown", "https://issuer.example", "sefir-api");
        let token = unknown_kid
            .issue_at(now, "user-1", &[], &[])
            .expect("token");
        assert!(verifier.verify(&token).is_err());

        let strict_typ = make_verifier(
            config().require_typ("at+jwt"),
            &jwks(std::slice::from_ref(&jwk1)),
        );
        let token = issuer(1, "test-key-1", "https://issuer.example", "sefir-api")
            .issue_at(now, "user-1", &[], &[])
            .expect("token");
        assert!(strict_typ.verify(&token).is_err());
        let any_typ = make_verifier(config().allow_any_typ(), &jwks(&[jwk1]));
        assert!(any_typ.verify(&token).is_ok());
    }

    #[test]
    fn disallowed_algorithms_and_embedded_key_headers_are_rejected() {
        let (_, jwk1) = key_pair(1);
        let verifier = make_verifier(config(), &jwks(&[jwk1]));
        let issuer = issuer(1, "test-key-1", "https://issuer.example", "sefir-api");
        let now = SystemTime::now();
        let claims = TokenClaims {
            sub: "user-1".to_owned(),
            iss: "https://issuer.example".to_owned(),
            aud: "sefir-api".to_owned(),
            exp: unix_secs(now) + 300,
            iat: unix_secs(now),
            nbf: Some(unix_secs(now)),
            jti: None,
            roles: vec![],
            scopes: vec![],
            extra: Map::new(),
        };
        let claims_json = serde_json::to_value(&claims).expect("claims JSON");

        // alg: none cannot pass header parsing or the pinned allowlist.
        let none = manual_token(
            json!({"alg":"none","typ":"JWT","kid":"test-key-1"}),
            claims_json.clone(),
            "",
        );
        assert!(verifier.verify(&none).is_err());

        // HS256 is explicitly rejected before any key lookup.
        let hs256 = manual_token(
            json!({"alg":"HS256","typ":"JWT","kid":"test-key-1"}),
            claims_json.clone(),
            "AAAA",
        );
        assert!(verifier.verify(&hs256).is_err());

        // Valid algorithm, but the header points at external/embedded keys.
        for header in [
            json!({"alg":"EdDSA","typ":"JWT","kid":"test-key-1","jku":"https://evil.example/jwks.json"}),
            json!({"alg":"EdDSA","typ":"JWT","kid":"test-key-1","x5u":"https://evil.example/cert.pem"}),
            json!({"alg":"EdDSA","typ":"JWT","kid":"test-key-1","jwk":{"kty":"OKP"}}),
        ] {
            let token = manual_token(header, claims_json.clone(), "AAAA");
            assert!(verifier.verify(&token).is_err());
        }

        // A token signed by the key but with a typ the verifier did not ask for.
        let token = issuer.encode_claims(&claims).expect("signed");
        assert!(verifier.verify(&token).is_ok());
    }

    #[test]
    fn jwks_rotation_keeps_old_keys_until_refreshed_and_bad_refresh_is_atomic() {
        let (_, jwk1) = key_pair(1);
        let (_, jwk2) = key_pair(2);
        let verifier = make_verifier(config(), &jwks(std::slice::from_ref(&jwk1)));
        let issuer1 = issuer(1, "test-key-1", "https://issuer.example", "sefir-api");
        let issuer2 = issuer(2, "test-key-2", "https://issuer.example", "sefir-api");
        let token1 = issuer1.issue("user-1", &[], &[]).expect("token");
        let token2 = issuer2.issue("user-2", &[], &[]).expect("token");

        assert!(verifier.verify(&token1).is_ok());
        assert!(verifier.verify(&token2).is_err());

        // Overlap window: publish both keys.
        verifier
            .refresh(&jwks(&[jwk1.clone(), jwk2.clone()]))
            .expect("refresh");
        assert!(verifier.verify(&token1).is_ok());
        assert!(verifier.verify(&token2).is_ok());
        assert_eq!(verifier.key_count(), 2);

        // Invalid refresh leaves the current key set untouched.
        assert!(verifier.refresh("{}").is_err());
        assert!(
            verifier
                .refresh(&jwks(&["{\"kty\":\"OKP\",\"kid\":\"x\"}".to_owned()]))
                .is_err()
        );
        assert!(verifier.verify(&token1).is_ok());
        assert_eq!(verifier.key_count(), 2);

        // Retire the old key: tokens signed by it stop verifying.
        verifier.refresh(&jwks(&[jwk2])).expect("refresh");
        assert!(verifier.verify(&token1).is_err());
        assert!(verifier.verify(&token2).is_ok());
        assert_eq!(verifier.key_count(), 1);
    }

    #[test]
    fn invalid_jwks_documents_and_configs_are_rejected() {
        let (_, jwk1) = key_pair(1);
        let key_json = jwk1.clone();

        assert!(JwtVerifier::from_jwks(config(), "not json").is_err());
        assert!(JwtVerifier::from_jwks(config(), "{}").is_err());
        assert!(JwtVerifier::from_jwks(config(), r#"{"keys":[]}"#).is_err());
        // Duplicate kid.
        assert!(
            JwtVerifier::from_jwks(config(), &jwks(&[key_json.clone(), key_json.clone()])).is_err()
        );
        // Missing alg.
        assert!(
            JwtVerifier::from_jwks(
                config(),
                &jwks(&[r#"{"kty":"OKP","crv":"Ed25519","kid":"a"}"#.to_owned()])
            )
            .is_err()
        );
        // Encryption key is not a signing key.
        let mut enc = key_json.clone();
        enc = enc.replace("\"use\":\"sig\"", "\"use\":\"enc\"");
        assert!(JwtVerifier::from_jwks(config(), &jwks(&[enc])).is_err());
        // Key's algorithm not in the pinned list.
        let rsa_only = JwtConfig::new("https://issuer.example", "sefir-api");
        assert!(JwtVerifier::from_jwks(rsa_only, &jwks(&[key_json])).is_err());
        // HMAC cannot be configured for a verifier.
        let hmac = config().allowed_algorithms([Algorithm::HS256]);
        assert!(JwtVerifier::from_jwks(hmac, &jwks(&[key_pair(1).1])).is_err());
        // Empty audience/issuer rejected.
        assert!(
            JwtVerifier::from_jwks(
                JwtConfig::new("", "aud").allowed_algorithms([Algorithm::EdDSA]),
                &jwks(&[key_pair(1).1])
            )
            .is_err()
        );
        let (key, _) = key_pair(1);
        assert!(
            JwtIssuer::new(
                JwtIssuerConfig::new(
                    Algorithm::HS256,
                    "kid",
                    "issuer",
                    "aud",
                    Duration::from_secs(60)
                ),
                key
            )
            .is_err()
        );
    }
}
