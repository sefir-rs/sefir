//! Authentication and authorization for Sefir.
//!
//! The crate provides Argon2id password hashing, asymmetric JWT/JWKS
//! verification and issuance, opaque sessions with CSRF tokens, hashed API
//! keys, role/scope checks, and Axum extractors that integrate with
//! [`sefir_core::SefirState`].

mod api_key;
mod audit;
mod audit_file;
mod crypto;
mod error;
mod jwt;
mod mfa;
#[cfg(feature = "oidc")]
pub mod oidc;
mod password;
#[cfg(feature = "sea-orm-store")]
mod postgres_store;
mod rbac;
mod recent_auth;
#[cfg(feature = "redis-store")]
mod redis_store;
mod refresh;
mod service;
mod session;
mod throttle;
mod totp_cipher;

pub use api_key::{
    API_KEY_PREFIX, ApiKeyManager, ApiKeyRecord, ApiKeyStore, IssuedApiKey, MemoryApiKeyStore,
};
pub use audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink, MemoryAuditSink, NoopAuditSink};
pub use audit_file::{AuditFileReport, FileAuditSink};
pub use error::AuthError;
pub use jsonwebtoken::{Algorithm as JwtAlgorithm, DecodingKey, EncodingKey};
pub use jwt::{JwtConfig, JwtIssuer, JwtIssuerConfig, JwtVerifier, TokenClaims};
pub use mfa::{
    IssuedMfaChallenge, MfaChallenge, MfaChallengeConfig, MfaChallengeManager, RecoveryCodes,
    TotpAlgorithm, TotpConfig, TotpEnrollment, enroll_totp, find_recovery_code, generate_totp,
    verify_totp,
};
#[cfg(feature = "oidc")]
pub use oidc::{
    Audience, IdTokenClaims, OidcAuthorization, OidcClient, OidcClientBuilder, OidcError,
    OidcIdentity, OidcLoginTransaction, OidcProviderMetadata,
};
pub use password::{
    Argon2Calibration, MIN_ITERATIONS, MIN_MEMORY_KIB, MIN_OUTPUT_BYTES, PasswordHasher,
};
#[cfg(feature = "sea-orm-store")]
pub use postgres_store::{
    AUTH_SCHEMA_SQL, PostgresApiKeyStore, PostgresRefreshTokenStore, PostgresSessionStore,
    ensure_auth_schema,
};
pub use rbac::{AuthContext, AuthMethod, Rbac};
pub use recent_auth::{RecentAuth, RecentAuthStore};
#[cfg(feature = "redis-store")]
pub use redis_store::{
    RedisApiKeyStore, RedisLoginLimiter, RedisRecentAuth, RedisRefreshTokenStore, RedisSessionStore,
};
pub use refresh::{
    IssuedRefreshToken, IssuedSessionTokens, LinkedRefreshRotation, MemoryRefreshTokenStore,
    RefreshConfig, RefreshRotation, RefreshTokenManager, RefreshTokenRecord, RefreshTokenStore,
};
pub use service::{AuthService, AuthUser, CSRF_HEADER, OptionalAuthUser};
pub use session::{
    DEFAULT_SESSION_COOKIE, IssuedSession, LOCAL_SESSION_COOKIE, MemorySessionStore, SessionConfig,
    SessionManager, SessionRecord, SessionStore,
};
pub use throttle::{LoginDecision, LoginLimiter, LoginLimiterConfig, LoginThrottle};
pub use totp_cipher::TotpSecretCipher;
