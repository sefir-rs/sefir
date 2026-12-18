//! Production-oriented Sefir API template with PostgreSQL, session auth,
//! CSRF protection, security middleware, metrics, and health checks.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{HeaderValue, SET_COOKIE};
use axum::response::{IntoResponse, Response};
use sefir::prelude::*;
use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, DbErr, QueryResult, Statement, Value};
use serde::{Deserialize, Serialize};

fn statement(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

const REAUTH_TTL: Duration = Duration::from_secs(300);

/// Environment-driven application configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// PostgreSQL connection URL.
    pub database_url: String,
    /// Optional Redis URL for the shared rate limiter.
    pub redis_url: Option<String>,
    /// Host allowlist accepted by the security middleware.
    pub allowed_hosts: Vec<String>,
    /// Treat every request as HTTPS for HSTS and secure cookies.
    pub assume_https: bool,
    /// Enable `validate_production()` before serving.
    pub production: bool,
    /// Optional bootstrap admin email.
    pub admin_email: Option<String>,
    /// Optional bootstrap admin password (removed after seeding).
    pub admin_password: Option<String>,
    /// Audit HMAC key (at least 32 bytes); required in production.
    pub audit_key: Option<Secret<String>>,
    /// Append-only JSONL audit file path.
    pub audit_file: String,
    /// Interval in seconds for purging expired auth records.
    pub cleanup_interval_secs: u64,
}

impl Config {
    /// Reads configuration from environment variables.
    pub fn from_env() -> Result<Self, String> {
        let database_url =
            std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set".to_owned())?;
        let production =
            std::env::var("SEFIR_ENV").is_ok_and(|value| value.eq_ignore_ascii_case("production"));
        let allowed_hosts = std::env::var("SEFIR_ALLOWED_HOSTS")
            .unwrap_or_else(|_| "localhost:3000,127.0.0.1:3000".to_owned())
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_owned)
            .collect();
        let redis_url = std::env::var("REDIS_URL")
            .ok()
            .filter(|value| !value.is_empty());
        let assume_https = std::env::var("SEFIR_ASSUME_HTTPS")
            .is_ok_and(|value| value.eq_ignore_ascii_case("true") || value == "1");
        let admin_email = std::env::var("SEFIR_ADMIN_EMAIL")
            .ok()
            .filter(|v| !v.is_empty());
        let admin_password = std::env::var("SEFIR_ADMIN_PASSWORD")
            .ok()
            .filter(|v| !v.is_empty());
        let audit_key = std::env::var("SEFIR_AUDIT_KEY")
            .ok()
            .filter(|value| !value.is_empty())
            .map(Secret::new);
        let audit_file = std::env::var("SEFIR_AUDIT_FILE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "data/audit.jsonl".to_owned());
        let cleanup_interval_secs = match std::env::var("SEFIR_CLEANUP_INTERVAL_SECS") {
            Ok(value) if !value.trim().is_empty() => value
                .trim()
                .parse::<u64>()
                .map_err(|_| "SEFIR_CLEANUP_INTERVAL_SECS must be a positive integer".to_owned())?,
            _ => 15 * 60,
        };
        if cleanup_interval_secs == 0 {
            return Err("SEFIR_CLEANUP_INTERVAL_SECS must be a positive integer".to_owned());
        }
        Ok(Self {
            database_url,
            redis_url,
            allowed_hosts,
            assume_https,
            production,
            admin_email,
            admin_password,
            audit_key,
            audit_file,
            cleanup_interval_secs,
        })
    }
}

/// Request body for logging in.
#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct LoginInput {
    /// Account email address.
    #[validate(email)]
    pub email: String,
    /// Account password.
    #[validate(length(min = 8, max = 256))]
    pub password: String,
}

/// Request body for creating an item.
#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateItem {
    /// Item display name.
    #[validate(length(min = 1, max = 120))]
    pub name: String,
}

/// An owned item returned by the API.
#[derive(Debug, Serialize, Schema)]
pub struct Item {
    /// Database identifier.
    pub id: i64,
    /// Authenticated owner subject.
    pub owner_id: String,
    /// Item display name.
    pub name: String,
}

/// Builds the application, connects and migrates the database, and enforces
/// `validate_production()` when `SEFIR_ENV=production`.
pub async fn build_app(config: Config) -> Result<App, Box<dyn std::error::Error>> {
    let db = Database::connect(&config.database_url).await?;
    db.migrate("migrations").await?;
    ensure_auth_schema(&db).await?;
    let hasher = PasswordHasher::default();
    if let (Some(email), Some(password)) = (&config.admin_email, &config.admin_password) {
        let password_hash = hasher.hash_password(password)?;
        db.connection()
            .execute(statement(
                "INSERT INTO users (id, email, password_hash, roles) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (email) DO NOTHING",
                vec![
                    Value::from("admin"),
                    Value::from(email.as_str()),
                    Value::from(password_hash.as_str()),
                    Value::from("admin,member"),
                ],
            ))
            .await
            .map_err(DataError::from)?;
    }

    let session_store = Arc::new(PostgresSessionStore::new(db.clone()));
    let refresh_store = Arc::new(PostgresRefreshTokenStore::new(db.clone()));
    let api_key_store = Arc::new(PostgresApiKeyStore::new(db.clone()));
    let sessions = SessionManager::new(session_store.clone(), SessionConfig::default())?;

    let audit: Arc<dyn AuditSink> = match config.audit_key.clone() {
        Some(key) => {
            if let Some(parent) = Path::new(&config.audit_file)
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                std::fs::create_dir_all(parent)?;
            }
            Arc::new(FileAuditSink::open(&config.audit_file, key)?)
        }
        None if config.production => {
            return Err("SEFIR_AUDIT_KEY must be set when SEFIR_ENV=production".into());
        }
        None => {
            tracing::warn!(
                "SEFIR_AUDIT_KEY is not set; using an in-memory audit sink for development"
            );
            Arc::new(MemoryAuditSink::new())
        }
    };
    let auth = AuthService::new()
        .with_sessions(sessions.clone())
        .with_audit_sink(audit);

    let throttle: Arc<dyn LoginThrottle> = match config.redis_url.as_deref() {
        Some(redis_url) => {
            Arc::new(RedisLoginLimiter::connect(redis_url, LoginLimiterConfig::default()).await?)
        }
        None => Arc::new(PostgresLoginLimiter::new(
            db.clone(),
            LoginLimiterConfig::default(),
        )?),
    };
    let recent_auth: Arc<dyn RecentAuthStore> = match config.redis_url.as_deref() {
        Some(redis_url) => Arc::new(RedisRecentAuth::connect(redis_url, REAUTH_TTL).await?),
        None => Arc::new(PostgresRecentAuth::new(db.clone(), REAUTH_TTL)?),
    };
    let cleanup_recent = PostgresRecentAuth::new(db.clone(), REAUTH_TTL)?;
    let cleanup_throttle = PostgresLoginLimiter::new(db.clone(), LoginLimiterConfig::default())?;
    let cleanup_mfa = PostgresMfaChallengeStore::new(db.clone());

    let cleanup_sessions = session_store.clone();
    let cleanup_refresh = refresh_store.clone();
    let cleanup_keys = api_key_store.clone();
    let cleanup_interval = Duration::from_secs(config.cleanup_interval_secs);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cleanup_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match cleanup_sessions.purge_expired().await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(removed, "purged expired sessions")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "session cleanup failed"),
            }
            match cleanup_refresh.purge_expired().await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(removed, "purged expired refresh tokens")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "refresh-token cleanup failed"),
            }
            match cleanup_keys.purge_expired().await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(removed, "purged expired API keys")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "API-key cleanup failed"),
            }
            match cleanup_recent.purge_expired().await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(removed, "purged expired re-authentication windows")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "recent-auth cleanup failed"),
            }
            match cleanup_throttle.purge_expired().await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(removed, "purged expired login throttle rows")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "login throttle cleanup failed"),
            }
            match cleanup_mfa.purge_expired().await {
                Ok(removed) if removed > 0 => {
                    tracing::info!(removed, "purged expired MFA challenges")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "MFA challenge cleanup failed"),
            }
        }
    });

    let header_policy = HeaderPolicy {
        hsts: Some(Hsts::new(Duration::from_secs(365 * 24 * 60 * 60)).include_subdomains(true)),
        ..HeaderPolicy::default()
    };
    let mut security = Security::new()
        .allowed_hosts(config.allowed_hosts)
        .headers(header_policy)
        .assume_https(config.assume_https);
    security = match config.redis_url.as_deref() {
        Some(redis_url) => {
            let limiter = RedisRateLimit::connect(redis_url, 120, Duration::from_secs(60)).await?;
            security.rate_limiter(Arc::new(limiter))
        }
        None => security.rate_limit(RateLimit::new(120, Duration::from_secs(60))),
    };

    let health_db = db.clone();
    let app = App::new()
        .security(security)
        .state(db)
        .state(sessions)
        .state(hasher)
        .state(throttle)
        .state(recent_auth)
        .auth(auth)
        .routes(routes![login, logout, me, list_items, create_item])
        .observe(ObserveConfig::new().health_check("database", move || {
            let db = health_db.clone();
            async move { db.ping().await.map_err(|error| error.to_string()) }
        }));

    if config.production {
        app.validate_production()?;
    }
    Ok(app)
}

#[post("/auth/login", tag = "auth", summary = "Log in and start a session")]
async fn login(
    State(db): State<Database>,
    State(sessions): State<SessionManager>,
    State(hasher): State<PasswordHasher>,
    State(auth): State<AuthService>,
    State(throttle): State<Arc<dyn LoginThrottle>>,
    Validated(Json(input)): Validated<Json<LoginInput>>,
) -> ApiResult<Response> {
    let account = input.email.trim();
    if matches!(
        throttle.check(account).await.map_err(throttle_error)?,
        LoginDecision::Throttled { .. }
    ) {
        auth.emit(
            AuditEvent::new(AuditAction::LoginFailed, AuditOutcome::Denied)
                .with_reason("login_throttled"),
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_throttled",
            "Too many failed login attempts. Please try again later.",
        ));
    }
    let row = db
        .connection()
        .query_one(statement(
            "SELECT id, password_hash, roles FROM users WHERE email = $1",
            vec![Value::from(input.email.as_str())],
        ))
        .await
        .map_err(DataError::from)?;
    let stored_hash: Option<String> = row
        .as_ref()
        .map(|row| row.try_get("", "password_hash"))
        .transpose()
        .map_err(DataError::from)?;
    if !hasher.verify_or_dummy(&input.password, stored_hash.as_deref()) {
        throttle
            .record_failure(account)
            .await
            .map_err(throttle_error)?;
        auth.emit(AuditEvent::new(
            AuditAction::LoginFailed,
            AuditOutcome::Failure,
        ));
        return Err(ApiError::unauthorized("Invalid email or password."));
    }
    let Some(row) = row else {
        throttle
            .record_failure(account)
            .await
            .map_err(throttle_error)?;
        auth.emit(AuditEvent::new(
            AuditAction::LoginFailed,
            AuditOutcome::Failure,
        ));
        return Err(ApiError::unauthorized("Invalid email or password."));
    };
    let id: String = row.try_get("", "id").map_err(DataError::from)?;
    let roles_text: String = row.try_get("", "roles").map_err(DataError::from)?;
    let roles: Vec<String> = roles_text
        .split(',')
        .map(str::trim)
        .filter(|role| !role.is_empty())
        .map(str::to_owned)
        .collect();
    throttle
        .record_success(account)
        .await
        .map_err(throttle_error)?;
    let issued = sessions
        .create(id.clone(), roles, Vec::new())
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to create session");
            ApiError::internal("Could not create a session.")
        })?;
    let cookie = sessions
        .set_cookie_header(&issued.session_token)
        .map_err(|error| {
            tracing::error!(%error, "failed to build session cookie");
            ApiError::internal("Could not create a session.")
        })?;
    auth.emit(AuditEvent::new(AuditAction::LoginSucceeded, AuditOutcome::Success).with_subject(id));
    let mut response = Json(serde_json::json!({ "csrf_token": issued.csrf_token })).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|error| {
            tracing::error!(%error, "invalid session cookie header");
            ApiError::internal("Could not create a session.")
        })?,
    );
    Ok(response)
}

#[post(
    "/auth/logout",
    status = 204,
    tag = "auth",
    summary = "End the current session"
)]
async fn logout(
    State(sessions): State<SessionManager>,
    State(recent_auth): State<Arc<dyn RecentAuthStore>>,
    user: AuthUser,
) -> ApiResult<Response> {
    if let Some(session_id) = user.context().session_id.as_deref() {
        sessions.revoke_by_id(session_id).await.map_err(|error| {
            tracing::error!(%error, "failed to revoke session");
            ApiError::internal("Could not log out.")
        })?;
        recent_auth
            .revoke(session_id)
            .await
            .map_err(ApiError::internal_from)?;
    }
    let mut response = NoContent.into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&sessions.clear_cookie_header()).map_err(|error| {
            tracing::error!(%error, "invalid clear-cookie header");
            ApiError::internal("Could not log out.")
        })?,
    );
    Ok(response)
}

#[get(
    "/auth/me",
    tag = "auth",
    summary = "Return the authenticated principal"
)]
async fn me(user: AuthUser) -> Json<serde_json::Value> {
    let context = user.context();
    Json(serde_json::json!({
        "subject": context.subject,
        "roles": context.roles,
        "scopes": context.scopes,
        "method": context.method.as_str(),
    }))
}

#[get(
    "/api/items",
    tag = "items",
    summary = "List items owned by the caller"
)]
async fn list_items(State(db): State<Database>, user: AuthUser) -> ApiResult<Json<Vec<Item>>> {
    let rows = db
        .connection()
        .query_all(statement(
            "SELECT id, owner_id, name FROM items WHERE owner_id = $1 ORDER BY id DESC LIMIT 100",
            vec![Value::from(user.subject())],
        ))
        .await
        .map_err(DataError::from)?;
    let items = rows
        .into_iter()
        .map(row_to_item)
        .collect::<ApiResult<Vec<_>>>()?;
    Ok(Json(items))
}

#[post("/api/items", status = 201, tag = "items", summary = "Create an item")]
async fn create_item(
    user: AuthUser,
    tx: Tx,
    Validated(Json(input)): Validated<Json<CreateItem>>,
) -> ApiResult<Json<Item>> {
    let row = tx
        .query_one(statement(
            "INSERT INTO items (owner_id, name) VALUES ($1, $2) RETURNING id, owner_id, name",
            vec![
                Value::from(user.subject()),
                Value::from(input.name.as_str()),
            ],
        ))
        .await
        .map_err(DataError::from)?
        .ok_or_else(|| {
            DataError::SeaOrm(DbErr::RecordNotFound(
                "item insert returned no row".to_owned(),
            ))
        })?;
    let item = row_to_item(row)?;
    tx.commit().await?;
    Ok(Json(item))
}

fn throttle_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "login throttle backend failed");
    ApiError::internal("Authentication is temporarily unavailable.")
}

fn row_to_item(row: QueryResult) -> ApiResult<Item> {
    Ok(Item {
        id: row.try_get("", "id").map_err(DataError::from)?,
        owner_id: row.try_get("", "owner_id").map_err(DataError::from)?,
        name: row.try_get("", "name").map_err(DataError::from)?,
    })
}
