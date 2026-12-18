//! # Sefir
//!
//! Sefir is a secure-by-default, FastAPI-style web API framework for Rust. It
//! combines attribute-based route definitions, typed extractors, derive-based
//! validation, automatic OpenAPI 3.1 documentation, and RFC 9457 Problem
//! Details errors on top of Tokio, Hyper, Tower, and Axum.
//!
//! > **Status:** v0.1 is an experimental core. Authentication, CSRF/CORS and
//! > production hardening modules are scheduled for later releases; do not
//! > expose a Sefir app directly to the public internet yet.
//!
//! ## Quick start
//!
//! ```no_run
//! use sefir::prelude::*;
//! use serde::Deserialize;
//!
//! #[derive(Deserialize, Schema, Validate)]
//! struct CreateGreeting {
//!     /// Who the greeting is for.
//!     #[validate(length(min = 1, max = 50))]
//!     name: String,
//! }
//!
//! #[post("/greetings", status = 201, tag = "greetings", summary = "Create a greeting")]
//! async fn create_greeting(
//!     Validated(Json(input)): Validated<Json<CreateGreeting>>,
//! ) -> ApiResult<Json<String>> {
//!     Ok(Json(format!("Hello, {}!", input.name)))
//! }
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     sefir::init_tracing();
//!     App::new()
//!         .routes(routes![create_greeting])
//!         .openapi("Greetings API", "1.0.0")
//!         .docs("/docs")
//!         .serve("127.0.0.1:3000".parse()?)
//!         .await?;
//!     Ok(())
//! }
//! ```
//!
//! Run the server, open `http://127.0.0.1:3000/docs`, and try the endpoint.
//! Validation failures return `422` with `application/problem+json` and a
//! field-level error list.

#![doc(html_root_url = "https://docs.rs/sefir/0.1.0")]

mod app;
#[cfg(feature = "mcp")]
pub mod mcp;
#[cfg(all(feature = "mcp", feature = "auth"))]
mod mcp_auth;
mod test_client;

pub use app::{App, ProductionConfigError};
#[cfg(feature = "mcp")]
pub use mcp::{McpAuthorizer, McpConfig, McpOperation};
#[cfg(all(feature = "mcp", feature = "auth"))]
pub use mcp_auth::{MCP_BASE_PERMISSION, MCP_HIDDEN_ROUTES_PERMISSION, McpRbacAuthorizer};
#[cfg(feature = "audit-forward")]
pub use sefir_auth::HttpAuditForwarder;
#[cfg(feature = "auth")]
pub use sefir_auth::{
    API_KEY_PREFIX, ApiKeyManager, ApiKeyRecord, ApiKeyStore, Argon2Calibration, AuditAction,
    AuditBatchConfig, AuditBatchForwarder, AuditBatchReport, AuditBatchWorker, AuditEvent,
    AuditFileReport, AuditOutcome, AuditSink, AuthContext, AuthError, AuthMethod, AuthService,
    AuthUser, BatchedAuditSink, CSRF_HEADER, DecodingKey, EncodingKey, FileAuditSink,
    FileSecretKeyProvider, IssuedApiKey, IssuedMfaChallenge, IssuedRefreshToken, IssuedSession,
    IssuedSessionTokens, JwtAlgorithm, JwtConfig, JwtIssuer, JwtIssuerConfig, JwtVerifier,
    LinkedRefreshRotation, LoginDecision, LoginLimiter, LoginLimiterConfig, LoginThrottle,
    MemoryApiKeyStore, MemoryAuditSink, MemoryMfaChallengeStore, MemoryMfaFactorStore,
    MemoryRefreshTokenStore, MemorySessionStore, MfaChallenge, MfaChallengeConfig,
    MfaChallengeManager, MfaChallengeService, MfaChallengeStore, MfaFactorRecord, MfaFactorService,
    MfaFactorStore, MfaFactorVerification, NoopAuditSink, OptionalAuthUser, PasswordHasher, Rbac,
    RecentAuth, RecentAuthStore, RecoveryCodes, RefreshConfig, RefreshRotation,
    RefreshTokenManager, RefreshTokenRecord, RefreshTokenStore, SessionConfig, SessionManager,
    SessionRecord, SessionStore, SpoolingAuditForwarder, TokenClaims, TotpAlgorithm, TotpConfig,
    TotpEnrollment, TotpSecretCipher, TotpSecretProtector, VersionedKey, VersionedTotpCipher,
    enroll_totp, find_recovery_code, generate_totp, verify_totp,
};
#[cfg(feature = "postgres-auth")]
pub use sefir_auth::{
    AUTH_SCHEMA_SQL, PostgresApiKeyStore, PostgresLoginLimiter, PostgresMfaChallengeStore,
    PostgresMfaFactorStore, PostgresRecentAuth, PostgresRefreshTokenStore, PostgresSessionStore,
    ensure_auth_schema,
};
#[cfg(feature = "oidc")]
pub use sefir_auth::{
    Audience, IdTokenClaims, MemoryOidcTransactionStore, OidcAuthorization, OidcCallback,
    OidcClient, OidcClientBuilder, OidcError, OidcIdentity, OidcLoginTransaction,
    OidcProviderMetadata, OidcTransactionStore, parse_oidc_callback,
};
#[cfg(feature = "redis-auth")]
pub use sefir_auth::{
    RedisApiKeyStore, RedisLoginLimiter, RedisMfaChallengeStore, RedisRecentAuth,
    RedisRefreshTokenStore, RedisSessionStore,
};
pub use sefir_core::{
    ApiError, ApiResult, ConfigError, DebugSettings, FieldError, FileKind, Json, Method, Multipart,
    MultipartField, MultipartLimits, NoContent, PROBLEM_TYPE_BASE, Path, ProblemDetails, Query,
    Schema, Secret, SefirState, SpooledField, SpooledFieldValue, SpooledFile, SpooledMultipart,
    SpooledMultipartConfig, State, Validate, Validated, ValidationErrors, detect_file_kind,
    is_valid_email, problem_type_uri, redact_config_json, routes, sanitize_file_name,
    validate_upload_content,
};
#[cfg(feature = "data")]
pub use sefir_data::{
    Cursor, DataError, Database, DatabaseConfig, ETag, Idempotency, IdempotencyConfig, Page,
    PageQuery, Preconditions, Tx, not_modified, sea_orm, with_etag,
};
pub use sefir_macros::{Schema, Validate, delete, get, head, options, patch, post, put};
#[cfg(feature = "observe")]
pub use sefir_observe::{HealthCheck, HealthRegistry, HealthReport, Metrics, ObserveConfig};
#[cfg(feature = "otel")]
pub use sefir_observe::{
    OtelConfig, OtelError, OtelExportReport, OtelExporter, OtelTraceBuffer, TraceContext,
    export_once, otel_trace_middleware,
};
#[cfg(feature = "redis")]
pub use sefir_security::RedisRateLimit;
pub use sefir_security::{
    ClientIp, Cors, HeaderPolicy, Hsts, RateLimit, RateLimitDecision, RateLimitError, RateLimiter,
    Security,
};
#[cfg(feature = "client")]
pub use sefir_security::{SafeHttpClient, SafeHttpError, SafeResponse, is_public_ip};
pub use serde_json;

/// The items most applications import with `use sefir::prelude::*;`.
pub mod prelude {
    pub use crate::{App, routes};
    #[cfg(all(feature = "mcp", feature = "auth"))]
    pub use crate::{MCP_BASE_PERMISSION, MCP_HIDDEN_ROUTES_PERMISSION, McpRbacAuthorizer};
    #[cfg(feature = "mcp")]
    pub use crate::{McpAuthorizer, McpConfig, McpOperation};
    #[cfg(feature = "audit-forward")]
    pub use sefir_auth::HttpAuditForwarder;
    #[cfg(feature = "auth")]
    pub use sefir_auth::{
        ApiKeyManager, ApiKeyRecord, Argon2Calibration, AuditAction, AuditBatchConfig,
        AuditBatchForwarder, AuditBatchReport, AuditBatchWorker, AuditEvent, AuditFileReport,
        AuditOutcome, AuditSink, AuthMethod, AuthService, AuthUser, BatchedAuditSink, CSRF_HEADER,
        EncodingKey, FileAuditSink, FileSecretKeyProvider, JwtAlgorithm, JwtConfig, JwtIssuer,
        JwtIssuerConfig, JwtVerifier, LinkedRefreshRotation, LoginDecision, LoginLimiter,
        LoginLimiterConfig, LoginThrottle, MemoryApiKeyStore, MemoryAuditSink,
        MemoryMfaChallengeStore, MemoryMfaFactorStore, MemoryRefreshTokenStore, MemorySessionStore,
        MfaChallengeConfig, MfaChallengeManager, MfaChallengeService, MfaChallengeStore,
        MfaFactorRecord, MfaFactorService, MfaFactorStore, MfaFactorVerification, OptionalAuthUser,
        PasswordHasher, Rbac, RecentAuth, RecentAuthStore, RecoveryCodes, RefreshConfig,
        RefreshRotation, RefreshTokenManager, RefreshTokenRecord, RefreshTokenStore, SessionConfig,
        SessionManager, SessionRecord, SessionStore, SpoolingAuditForwarder, TotpAlgorithm,
        TotpConfig, TotpEnrollment, TotpSecretCipher, TotpSecretProtector, VersionedKey,
        VersionedTotpCipher, enroll_totp, find_recovery_code, generate_totp, verify_totp,
    };
    #[cfg(feature = "oidc")]
    pub use sefir_auth::{
        MemoryOidcTransactionStore, OidcCallback, OidcClient, OidcError, OidcLoginTransaction,
        OidcTransactionStore, parse_oidc_callback,
    };
    #[cfg(feature = "postgres-auth")]
    pub use sefir_auth::{
        PostgresApiKeyStore, PostgresLoginLimiter, PostgresMfaChallengeStore,
        PostgresMfaFactorStore, PostgresRecentAuth, PostgresRefreshTokenStore,
        PostgresSessionStore, ensure_auth_schema,
    };
    #[cfg(feature = "redis-auth")]
    pub use sefir_auth::{
        RedisApiKeyStore, RedisLoginLimiter, RedisMfaChallengeStore, RedisRecentAuth,
        RedisRefreshTokenStore, RedisSessionStore,
    };
    pub use sefir_core::{
        ApiError, ApiResult, ConfigError, DebugSettings, FileKind, Json, Multipart, MultipartField,
        MultipartLimits, NoContent, Path, Query, Schema, Secret, SpooledField, SpooledFieldValue,
        SpooledFile, SpooledMultipart, SpooledMultipartConfig, State, Validate, Validated,
        detect_file_kind, redact_config_json, sanitize_file_name, validate_upload_content,
    };
    #[cfg(feature = "data")]
    pub use sefir_data::{
        Cursor, DataError, Database, DatabaseConfig, ETag, Idempotency, IdempotencyConfig, Page,
        PageQuery, Preconditions, Tx, not_modified, sea_orm, with_etag,
    };
    pub use sefir_macros::{Schema, Validate, delete, get, head, options, patch, post, put};
    #[cfg(feature = "observe")]
    pub use sefir_observe::{HealthCheck, HealthRegistry, HealthReport, Metrics, ObserveConfig};
    #[cfg(feature = "otel")]
    pub use sefir_observe::{OtelConfig, OtelExporter, TraceContext};
    #[cfg(feature = "redis")]
    pub use sefir_security::RedisRateLimit;
    #[cfg(feature = "client")]
    pub use sefir_security::SafeHttpClient;
    pub use sefir_security::{
        ClientIp, Cors, HeaderPolicy, Hsts, RateLimit, RateLimitDecision, RateLimitError,
        RateLimiter, Security,
    };
    pub use serde_json;
}

/// In-memory test utilities.
pub mod test {
    pub use crate::test_client::{TestClient, TestRequest, TestResponse};
}

#[doc(hidden)]
pub mod __private {
    pub use sefir_core as core;
    #[cfg(feature = "openapi")]
    pub use sefir_openapi as openapi;
}

/// Installs a tracing subscriber if none is set yet.
///
/// The filter comes from `RUST_LOG` when present, otherwise it defaults to
/// `info,sefir=debug`. Calling this more than once is harmless.
pub fn init_tracing() {
    use tracing_subscriber::EnvFilter;

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,sefir=debug"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}
