//! A complete field service company built from Sefir parts: accounts with
//! sessions and CSRF protection, the `sefir-fieldservice` module (requests,
//! quotes, scheduling, privacy-aware technician location, invoices, reviews,
//! warranty), plus metrics and health checks.
//!
//! The payment provider is [`MockPaymentProvider`]. It never moves money, so
//! the example refuses to start with `SEFIR_ENV=production`. Implement
//! [`sefir_commerce::payment::PaymentProvider`] for your processor to go live.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{HeaderValue, SET_COOKIE};
use axum::response::{IntoResponse, Response};
use sefir::prelude::*;
use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, Statement, Value};
use sefir_commerce::money::Currency;
use sefir_commerce::payment::MockPaymentProvider;
use sefir_commerce::pricing::{TaxMode, TaxRate};
use sefir_fieldservice::{FieldService, FieldServiceConfig, install};
use serde::Deserialize;

fn statement(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

/// Environment-driven configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// PostgreSQL connection URL.
    pub database_url: String,
    /// Host allowlist for the security middleware.
    pub allowed_hosts: Vec<String>,
    /// Treat requests as HTTPS (set behind a TLS-terminating proxy).
    pub assume_https: bool,
    /// Use cookies without the `Secure` flag so plain-HTTP localhost works.
    pub insecure_cookies: bool,
    /// Refuse test-only components.
    pub production: bool,
    /// Shop currency.
    pub currency: Currency,
    /// Whether listed prices include tax.
    pub tax_inclusive: bool,
    /// Default tax rate in basis points.
    pub default_tax_bps: u32,
    /// The company's UTC offset in minutes, used for calendar days.
    pub utc_offset_minutes: i32,
    /// Webhook signing secret for the mock provider (32 bytes or more).
    pub webhook_secret: Secret<String>,
    /// Optional bootstrap administrator email.
    pub admin_email: Option<String>,
    /// Optional bootstrap administrator password.
    pub admin_password: Option<Secret<String>>,
}

impl Config {
    /// Reads configuration from environment variables.
    ///
    /// # Errors
    ///
    /// Returns a message for missing or invalid values.
    pub fn from_env() -> Result<Self, String> {
        let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let flag = |name: &str| {
            var(name).is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
        };
        let currency_code = var("FS_CURRENCY").unwrap_or_else(|| "TRY".to_owned());
        Ok(Self {
            database_url: var("DATABASE_URL").ok_or("DATABASE_URL must be set")?,
            allowed_hosts: var("SEFIR_ALLOWED_HOSTS")
                .unwrap_or_else(|| "localhost:3000,127.0.0.1:3000".to_owned())
                .split(',')
                .map(|host| host.trim().to_owned())
                .filter(|host| !host.is_empty())
                .collect(),
            assume_https: flag("SEFIR_ASSUME_HTTPS"),
            insecure_cookies: flag("FS_INSECURE_COOKIES"),
            production: var("SEFIR_ENV")
                .is_some_and(|value| value.eq_ignore_ascii_case("production")),
            currency: Currency::from_code(&currency_code)
                .ok_or_else(|| format!("unsupported FS_CURRENCY `{currency_code}`"))?,
            tax_inclusive: var("FS_TAX_INCLUSIVE").is_none_or(|value| value != "false"),
            default_tax_bps: match var("FS_DEFAULT_TAX_BPS") {
                Some(text) => text
                    .parse()
                    .map_err(|_| "FS_DEFAULT_TAX_BPS must be an integer".to_owned())?,
                None => 0,
            },
            utc_offset_minutes: match var("FS_UTC_OFFSET_MINUTES") {
                Some(text) => text
                    .parse()
                    .map_err(|_| "FS_UTC_OFFSET_MINUTES must be an integer".to_owned())?,
                None => 0,
            },
            webhook_secret: Secret::new(
                var("FS_WEBHOOK_SECRET").ok_or("FS_WEBHOOK_SECRET must be set")?,
            ),
            admin_email: var("FS_ADMIN_EMAIL"),
            admin_password: var("FS_ADMIN_PASSWORD").map(Secret::new),
        })
    }
}

/// Request body for creating an account.
#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct RegisterInput {
    /// Account email address.
    #[validate(email, length(max = 254))]
    pub email: String,
    /// Account password.
    #[validate(length(min = 8, max = 256))]
    pub password: String,
}

/// Request body for logging in.
#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct LoginInput {
    /// Account email address.
    #[validate(email)]
    pub email: String,
    /// Account password.
    #[validate(length(min = 1, max = 256))]
    pub password: String,
}

const USERS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS sefir_fs_users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    roles TEXT NOT NULL DEFAULT 'customer'
)";

const USERS_SCHEMA_LOCK_KEY: i64 = 0x5EF1_F5E4_0001;

/// Creates the users table. The advisory lock keeps concurrent starts from
/// colliding on PostgreSQL catalog rows, which `IF NOT EXISTS` alone does not
/// prevent.
async fn ensure_users_table(db: &Database) -> Result<(), DataError> {
    let tx = db.begin().await?;
    tx.query_one(statement(
        "SELECT pg_advisory_xact_lock($1)",
        vec![Value::from(USERS_SCHEMA_LOCK_KEY)],
    ))
    .await
    .map_err(DataError::from)?;
    tx.execute_unprepared(USERS_SCHEMA)
        .await
        .map_err(DataError::from)?;
    tx.commit().await.map_err(DataError::from)?;
    Ok(())
}

/// Connects, creates the schemas, and returns the finished application.
///
/// # Errors
///
/// Returns an error when the database is unreachable, the configuration is
/// invalid, or production checks fail.
pub async fn build_app(config: Config) -> Result<App, Box<dyn std::error::Error>> {
    let db = Database::connect(&config.database_url).await?;
    ensure_auth_schema(&db).await?;
    ensure_users_table(&db).await?;

    let hasher = PasswordHasher::default();
    if let (Some(email), Some(password)) = (&config.admin_email, &config.admin_password) {
        let hash = hasher.hash_password(password.expose_secret())?;
        db.connection()
            .execute(statement(
                "INSERT INTO sefir_fs_users (id, email, password_hash, roles) \
                 VALUES ($1, $2, $3, 'admin,customer') ON CONFLICT (email) DO NOTHING",
                vec![
                    Value::from(format!("admin-{}", email.to_ascii_lowercase())),
                    Value::from(email.to_ascii_lowercase()),
                    Value::from(hash.as_str()),
                ],
            ))
            .await
            .map_err(DataError::from)?;
    }

    let session_config = if config.insecure_cookies {
        SessionConfig::for_local_development()
    } else {
        SessionConfig::default()
    };
    let sessions = SessionManager::new(
        Arc::new(PostgresSessionStore::new(db.clone())),
        session_config,
    )?;
    let throttle: Arc<dyn LoginThrottle> = Arc::new(PostgresLoginLimiter::new(
        db.clone(),
        LoginLimiterConfig::default(),
    )?);
    let audit: Arc<dyn AuditSink> = Arc::new(MemoryAuditSink::new());
    let auth = AuthService::new()
        .with_sessions(sessions.clone())
        .with_audit_sink(audit);

    let provider = MockPaymentProvider::new(config.webhook_secret.clone())?;
    let settings = FieldServiceConfig::new(config.currency)
        .tax_mode(TaxMode::from_includes_tax(config.tax_inclusive))
        .default_tax_rate(TaxRate::from_bps(config.default_tax_bps)?)
        .utc_offset_minutes(config.utc_offset_minutes);
    let shop = FieldService::new(db.clone(), settings, Arc::new(provider))?;
    shop.migrate().await?;
    shop.spawn_sweeper(Duration::from_secs(60));
    if config.production {
        let issues = shop.production_issues();
        if !issues.is_empty() {
            return Err(format!("service is not production ready: {}", issues.join("; ")).into());
        }
    }

    let security = Security::new()
        .allowed_hosts(config.allowed_hosts)
        .assume_https(config.assume_https)
        .rate_limit(RateLimit::new(240, Duration::from_secs(60)));
    let health_db = db.clone();
    let app = App::new()
        .security(security)
        .idempotency(Idempotency::in_memory(IdempotencyConfig::default()))
        .state(db)
        .state(sessions)
        .state(hasher)
        .state(throttle)
        .auth(auth)
        .routes(routes![
            register,
            create_technician_account,
            login,
            logout,
            me
        ])
        .observe(ObserveConfig::new().health_check("database", move || {
            let db = health_db.clone();
            async move { db.ping().await.map_err(|error| error.to_string()) }
        }));
    let app = install(app, shop);
    if config.production {
        app.validate_production()?;
    }
    Ok(app)
}

#[post(
    "/auth/register",
    status = 201,
    tag = "auth",
    summary = "Create a customer account"
)]
async fn register(
    State(db): State<Database>,
    State(hasher): State<PasswordHasher>,
    Validated(Json(input)): Validated<Json<RegisterInput>>,
) -> ApiResult<Json<serde_json::Value>> {
    let email = input.email.trim().to_ascii_lowercase();
    let hash = hasher
        .hash_password(&input.password)
        .map_err(ApiError::internal_from)?;
    let id = format!("user-{}", uuid::Uuid::new_v4().simple());
    let inserted = db
        .connection()
        .execute(statement(
            "INSERT INTO sefir_fs_users (id, email, password_hash) VALUES ($1, $2, $3) \
             ON CONFLICT (email) DO NOTHING",
            vec![
                Value::from(id.as_str()),
                Value::from(email.as_str()),
                Value::from(hash.as_str()),
            ],
        ))
        .await
        .map_err(DataError::from)?;
    // The 409 reveals that an address is registered. Production shops usually
    // answer 202 and send an email instead; kept simple for the example.
    if inserted.rows_affected() == 0 {
        return Err(ApiError::conflict(
            "An account with this email already exists.",
        ));
    }
    Ok(Json(serde_json::json!({ "id": id })))
}

/// Request body for creating a technician account.
#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct TechnicianAccountInput {
    /// Sign-in email.
    #[validate(email, length(max = 254))]
    pub email: String,
    /// Initial password.
    #[validate(length(min = 8, max = 256))]
    pub password: String,
    /// Display name.
    #[validate(length(min = 1, max = 120))]
    pub name: String,
    /// Contact phone.
    pub phone: Option<String>,
    /// Home base used to rank dispatch suggestions.
    pub base: Option<sefir_fieldservice::geo::GeoPoint>,
    /// Services the technician can perform.
    #[validate(length(max = 100))]
    pub skills: Vec<uuid::Uuid>,
}

/// Creates a sign-in account with the technician role and the matching
/// technician profile in one step. Administrators only.
#[post(
    "/service/admin/technician-accounts",
    status = 201,
    tag = "admin",
    summary = "Create a technician account and profile"
)]
async fn create_technician_account(
    State(db): State<Database>,
    State(hasher): State<PasswordHasher>,
    State(service): State<FieldService>,
    user: AuthUser,
    Validated(Json(input)): Validated<Json<TechnicianAccountInput>>,
) -> ApiResult<Json<sefir_fieldservice::models::Technician>> {
    if !user.has_role(&service.config().admin_role) {
        return Err(ApiError::forbidden(
            "You do not have permission to do that.",
        ));
    }
    let email = input.email.trim().to_ascii_lowercase();
    let hash = hasher
        .hash_password(&input.password)
        .map_err(ApiError::internal_from)?;
    let id = format!("tech-{}", uuid::Uuid::new_v4().simple());
    let inserted = db
        .connection()
        .execute(statement(
            "INSERT INTO sefir_fs_users (id, email, password_hash, roles) VALUES ($1, $2, $3, 'technician') \
             ON CONFLICT (email) DO NOTHING",
            vec![Value::from(id.as_str()), Value::from(email.as_str()), Value::from(hash.as_str())],
        ))
        .await
        .map_err(DataError::from)?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::conflict(
            "An account with this email already exists.",
        ));
    }
    let technician = service
        .create_technician(sefir_fieldservice::models::CreateTechnician {
            user_id: id.clone(),
            name: input.name,
            phone: input.phone,
            base: input.base,
            skills: input.skills,
        })
        .await;
    match technician {
        Ok(technician) => Ok(Json(technician)),
        Err(error) => {
            // Do not leave a sign-in account without a profile.
            let _ = db
                .connection()
                .execute(statement(
                    "DELETE FROM sefir_fs_users WHERE id = $1",
                    vec![Value::from(id.as_str())],
                ))
                .await;
            Err(error.into())
        }
    }
}

#[post("/auth/login", tag = "auth", summary = "Log in and start a session")]
async fn login(
    State(db): State<Database>,
    State(sessions): State<SessionManager>,
    State(hasher): State<PasswordHasher>,
    State(throttle): State<Arc<dyn LoginThrottle>>,
    Validated(Json(input)): Validated<Json<LoginInput>>,
) -> ApiResult<Response> {
    let account = input.email.trim().to_ascii_lowercase();
    let throttle_error = |error: &dyn std::fmt::Display| {
        tracing::error!(%error, "login throttle backend failed");
        ApiError::internal("Authentication is temporarily unavailable.")
    };
    if matches!(
        throttle
            .check(&account)
            .await
            .map_err(|e| throttle_error(&e))?,
        LoginDecision::Throttled { .. }
    ) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_throttled",
            "Too many failed login attempts. Please try again later.",
        ));
    }
    let row = db
        .connection()
        .query_one(statement(
            "SELECT id, password_hash, roles FROM sefir_fs_users WHERE email = $1",
            vec![Value::from(account.as_str())],
        ))
        .await
        .map_err(DataError::from)?;
    let stored: Option<String> = row
        .as_ref()
        .map(|row| row.try_get("", "password_hash"))
        .transpose()
        .map_err(DataError::from)?;
    let verified = hasher.verify_or_dummy(&input.password, stored.as_deref());
    let Some(row) = row.filter(|_| verified) else {
        throttle
            .record_failure(&account)
            .await
            .map_err(|e| throttle_error(&e))?;
        return Err(ApiError::unauthorized("Invalid email or password."));
    };
    let id: String = row.try_get("", "id").map_err(DataError::from)?;
    let roles: Vec<String> = row
        .try_get::<String>("", "roles")
        .map_err(DataError::from)?
        .split(',')
        .map(|role| role.trim().to_owned())
        .filter(|role| !role.is_empty())
        .collect();
    throttle
        .record_success(&account)
        .await
        .map_err(|e| throttle_error(&e))?;
    let issued = sessions
        .create(id, roles, Vec::new())
        .await
        .map_err(ApiError::internal_from)?;
    let cookie = sessions
        .set_cookie_header(&issued.session_token)
        .map_err(ApiError::internal_from)?;
    let mut response = Json(serde_json::json!({ "csrf_token": issued.csrf_token })).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(ApiError::internal_from)?,
    );
    Ok(response)
}

#[post(
    "/auth/logout",
    status = 204,
    tag = "auth",
    summary = "End the current session"
)]
async fn logout(State(sessions): State<SessionManager>, user: AuthUser) -> ApiResult<Response> {
    if let Some(session_id) = user.context().session_id.as_deref() {
        sessions
            .revoke_by_id(session_id)
            .await
            .map_err(ApiError::internal_from)?;
    }
    let mut response = NoContent.into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&sessions.clear_cookie_header()).map_err(ApiError::internal_from)?,
    );
    Ok(response)
}

#[get("/auth/me", tag = "auth", summary = "Return the signed-in account")]
async fn me(user: AuthUser) -> Json<serde_json::Value> {
    let context = user.context();
    Json(serde_json::json!({ "subject": context.subject, "roles": context.roles }))
}
