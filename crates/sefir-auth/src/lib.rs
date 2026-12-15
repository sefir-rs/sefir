//! Authentication and authorization for Sefir.
//!
//! The crate provides Argon2id password hashing, asymmetric JWT/JWKS
//! verification and issuance, opaque sessions with CSRF tokens, hashed API
//! keys, role/scope checks, and Axum extractors that integrate with
//! [`sefir_core::SefirState`].

mod api_key;
mod crypto;
mod error;
mod jwt;
mod password;
mod rbac;
mod service;
mod session;

pub use api_key::{
    API_KEY_PREFIX, ApiKeyManager, ApiKeyRecord, ApiKeyStore, IssuedApiKey, MemoryApiKeyStore,
};
pub use error::AuthError;
pub use jsonwebtoken::{Algorithm as JwtAlgorithm, DecodingKey, EncodingKey};
pub use jwt::{JwtConfig, JwtIssuer, JwtIssuerConfig, JwtVerifier, TokenClaims};
pub use password::{MIN_ITERATIONS, MIN_MEMORY_KIB, MIN_OUTPUT_BYTES, PasswordHasher};
pub use rbac::{AuthContext, AuthMethod, Rbac};
pub use service::{AuthService, AuthUser, CSRF_HEADER, OptionalAuthUser};
pub use session::{
    DEFAULT_SESSION_COOKIE, IssuedSession, LOCAL_SESSION_COOKIE, MemorySessionStore, SessionConfig,
    SessionManager, SessionRecord, SessionStore,
};
