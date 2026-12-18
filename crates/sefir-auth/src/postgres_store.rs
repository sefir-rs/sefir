//! SeaORM/PostgreSQL-backed implementations of the session, refresh-token, and
//! API-key stores.
//!
//! Reuses [`sefir_data::Database`]'s SeaORM PostgreSQL connection. Tables are
//! `sefir_sessions`, `sefir_refresh_tokens`, and `sefir_api_keys`; apply the
//! embedded schema with [`ensure_auth_schema`] or use
//! `crates/sefir-auth/migrations-postgres/0001_auth_stores.sql` with
//! `Database::migrate`. Only hashes, public ids, role/scope JSON lists, and
//! Unix-second timestamps are stored; raw tokens/keys never reach SQL.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use sefir_data::Database;
use sefir_data::sea_orm::{
    ConnectionTrait, DatabaseBackend, QueryResult, Statement, TransactionTrait, Value,
};

use crate::api_key::{ApiKeyRecord, ApiKeyStore};
use crate::crypto::sha256_token;
use crate::error::AuthError;
use crate::mfa::{MfaChallenge, MfaChallengeStore};
use crate::mfa_service::{MfaFactorRecord, MfaFactorStore};
use crate::recent_auth::RecentAuthStore;
use crate::refresh::{RefreshTokenRecord, RefreshTokenStore};
use crate::session::{SessionRecord, SessionStore};
use crate::throttle::{LoginDecision, LoginLimiterConfig, LoginThrottle};

/// Embedded PostgreSQL schema for the auth stores (tables, indexes, and
/// constraints are idempotent).
pub const AUTH_SCHEMA_SQL: &str = concat!(
    include_str!("../migrations-postgres/0001_auth_stores.sql"),
    "\n",
    include_str!("../migrations-postgres/0002_auth_mfa_challenges.sql")
);

const AUTH_SCHEMA_LOCK_KEY: i64 = 0x5345_4649_5241_5554;
const MFA_CHALLENGE_LOCK_KEY: i64 = 0x5345_4649_524D_4641;
const LOGIN_LOCK_NAMESPACE: i32 = 0x5346_4C47;
const LOGIN_KEY_DOMAIN: &[u8] = b"sefir-login-limiter-v1:";
const DEFAULT_MAX_PENDING_MFA_CHALLENGES: usize = 100_000;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn store_error(error: sefir_data::sea_orm::DbErr) -> AuthError {
    AuthError::Store(format!("PostgreSQL auth store error: {error}"))
}

fn statement(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

fn optional_text(value: Option<&str>) -> Value {
    match value {
        Some(value) => Value::from(value),
        None => Value::String(None),
    }
}

fn optional_i64(value: Option<i64>) -> Value {
    match value {
        Some(value) => Value::from(value),
        None => Value::BigInt(None),
    }
}

fn to_i64(value: u64, field: &str) -> Result<i64, AuthError> {
    i64::try_from(value)
        .map_err(|_| AuthError::Store(format!("auth record field `{field}` exceeds BIGINT")))
}

fn to_u64(value: i64, field: &str) -> Result<u64, AuthError> {
    u64::try_from(value)
        .map_err(|_| AuthError::Store(format!("auth record field `{field}` is negative")))
}

fn row_u64(row: &QueryResult, field: &str) -> Result<u64, AuthError> {
    let value: i64 = row.try_get("", field).map_err(store_error)?;
    to_u64(value, field)
}

fn row_optional_u64(row: &QueryResult, field: &str) -> Result<Option<u64>, AuthError> {
    let value: Option<i64> = row.try_get("", field).map_err(store_error)?;
    value.map(|value| to_u64(value, field)).transpose()
}

fn row_string(row: &QueryResult, field: &str) -> Result<String, AuthError> {
    row.try_get("", field).map_err(store_error)
}

fn row_optional_string(row: &QueryResult, field: &str) -> Result<Option<String>, AuthError> {
    row.try_get("", field).map_err(store_error)
}

fn row_string_list(row: &QueryResult, field: &str, kind: &str) -> Result<Vec<String>, AuthError> {
    let encoded = row_string(row, field)?;
    serde_json::from_str(&encoded)
        .map_err(|error| AuthError::Store(format!("{kind} record `{field}` is invalid: {error}")))
}

fn parse_session(row: &QueryResult) -> Result<SessionRecord, AuthError> {
    Ok(SessionRecord {
        id: row_string(row, "id")?,
        subject: row_string(row, "subject")?,
        roles: row_string_list(row, "roles", "session")?,
        scopes: row_string_list(row, "scopes", "session")?,
        created_at: row_u64(row, "created_at")?,
        last_seen_at: row_u64(row, "last_seen_at")?,
        idle_expires_at: row_u64(row, "idle_expires_at")?,
        absolute_expires_at: row_u64(row, "absolute_expires_at")?,
        csrf_hash: row_string(row, "csrf_hash")?,
    })
}

fn parse_refresh(row: &QueryResult) -> Result<RefreshTokenRecord, AuthError> {
    Ok(RefreshTokenRecord {
        token_hash: row_string(row, "token_hash")?,
        family_id: row_string(row, "family_id")?,
        subject: row_string(row, "subject")?,
        roles: row_string_list(row, "roles", "refresh token")?,
        scopes: row_string_list(row, "scopes", "refresh token")?,
        created_at: row_u64(row, "created_at")?,
        expires_at: row_u64(row, "expires_at")?,
        consumed_at: row_optional_u64(row, "consumed_at")?,
        replaced_by: row_optional_string(row, "replaced_by")?,
        revoked_at: row_optional_u64(row, "revoked_at")?,
        session_id: row_optional_string(row, "session_id")?,
    })
}

fn parse_api_key(row: &QueryResult) -> Result<ApiKeyRecord, AuthError> {
    Ok(ApiKeyRecord {
        id: row_string(row, "id")?,
        key_hash: row_string(row, "key_hash")?,
        subject: row_string(row, "subject")?,
        roles: row_string_list(row, "roles", "API key")?,
        scopes: row_string_list(row, "scopes", "API key")?,
        created_at: row_u64(row, "created_at")?,
        expires_at: row_optional_u64(row, "expires_at")?,
    })
}

/// Creates the auth tables/indexes if they do not exist.
///
/// Idempotent (`CREATE TABLE IF NOT EXISTS`); for versioned deployment
/// migrations use `migrations-postgres/0001_auth_stores.sql` with
/// `sefir_data::Database::migrate`. Executes the statements of
/// [`AUTH_SCHEMA_SQL`] one by one through SeaORM.
///
/// # Errors
///
/// Returns [`AuthError::Store`] when a statement fails.
pub async fn ensure_auth_schema(db: &Database) -> Result<(), AuthError> {
    let cleaned = AUTH_SCHEMA_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let tx = db.connection().begin().await.map_err(store_error)?;
    // Serialize concurrent startup schema creation across instances; PostgreSQL
    // `CREATE TABLE IF NOT EXISTS` can still race on catalog unique indexes.
    tx.query_one(statement(
        "SELECT pg_advisory_xact_lock($1)",
        vec![Value::from(AUTH_SCHEMA_LOCK_KEY)],
    ))
    .await
    .map_err(store_error)?;
    for statement in cleaned.split(';') {
        let statement = statement.trim();
        if statement.is_empty() {
            continue;
        }
        tx.execute_unprepared(statement)
            .await
            .map_err(|error| AuthError::Store(format!("auth schema migration failed: {error}")))?;
    }
    tx.commit().await.map_err(store_error)?;
    Ok(())
}

/// PostgreSQL-backed [`SessionStore`].
#[derive(Clone)]
pub struct PostgresSessionStore {
    db: Database,
}

impl fmt::Debug for PostgresSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresSessionStore")
            .finish_non_exhaustive()
    }
}

impl PostgresSessionStore {
    /// Creates a store over `db` (call [`ensure_auth_schema`] first).
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }

    /// Deletes sessions whose idle or absolute expiry is at or before the
    /// current Unix time; returns how many rows were removed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the query fails.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes sessions expired at `now_secs` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the query fails.
    pub async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_sessions \
                 WHERE idle_expires_at <= $1 OR absolute_expires_at <= $1",
                vec![Value::from(to_i64(now_secs, "now_secs")?)],
            ))
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }
}

#[async_trait]
impl SessionStore for PostgresSessionStore {
    async fn insert(&self, token_hash: &str, record: SessionRecord) -> Result<(), AuthError> {
        let roles = serde_json::to_string(&record.roles)
            .map_err(|error| AuthError::Store(format!("session roles encode failed: {error}")))?;
        let scopes = serde_json::to_string(&record.scopes)
            .map_err(|error| AuthError::Store(format!("session scopes encode failed: {error}")))?;
        let result = self
            .db
            .connection()
            .execute(statement(
                "INSERT INTO sefir_sessions \
                 (token_hash, id, subject, roles, scopes, created_at, last_seen_at, \
                  idle_expires_at, absolute_expires_at, csrf_hash) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT DO NOTHING",
                vec![
                    Value::from(token_hash),
                    Value::from(record.id.as_str()),
                    Value::from(record.subject.as_str()),
                    Value::from(roles.as_str()),
                    Value::from(scopes.as_str()),
                    Value::from(to_i64(record.created_at, "created_at")?),
                    Value::from(to_i64(record.last_seen_at, "last_seen_at")?),
                    Value::from(to_i64(record.idle_expires_at, "idle_expires_at")?),
                    Value::from(to_i64(record.absolute_expires_at, "absolute_expires_at")?),
                    Value::from(record.csrf_hash.as_str()),
                ],
            ))
            .await
            .map_err(store_error)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::Store(
                "session token hash or id already exists".to_owned(),
            ));
        }
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT id, subject, roles, scopes, created_at, last_seen_at, \
                 idle_expires_at, absolute_expires_at, csrf_hash \
                 FROM sefir_sessions WHERE token_hash = $1",
                vec![Value::from(token_hash)],
            ))
            .await
            .map_err(store_error)?;
        row.as_ref().map(parse_session).transpose()
    }

    async fn touch(
        &self,
        token_hash: &str,
        last_seen_at: u64,
        idle_expires_at: u64,
    ) -> Result<(), AuthError> {
        self.db
            .connection()
            .execute(statement(
                "UPDATE sefir_sessions SET last_seen_at = $2, idle_expires_at = $3 \
                 WHERE token_hash = $1",
                vec![
                    Value::from(token_hash),
                    Value::from(to_i64(last_seen_at, "last_seen_at")?),
                    Value::from(to_i64(idle_expires_at, "idle_expires_at")?),
                ],
            ))
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn delete(&self, token_hash: &str) -> Result<bool, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_sessions WHERE token_hash = $1",
                vec![Value::from(token_hash)],
            ))
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_by_id(&self, id: &str) -> Result<bool, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_sessions WHERE id = $1",
                vec![Value::from(id)],
            ))
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn list(&self) -> Result<Vec<SessionRecord>, AuthError> {
        let rows = self
            .db
            .connection()
            .query_all(statement(
                "SELECT id, subject, roles, scopes, created_at, last_seen_at, \
                 idle_expires_at, absolute_expires_at, csrf_hash \
                 FROM sefir_sessions ORDER BY created_at ASC, id ASC",
                Vec::new(),
            ))
            .await
            .map_err(store_error)?;
        rows.iter().map(parse_session).collect()
    }
}

/// PostgreSQL-backed [`RefreshTokenStore`].
#[derive(Clone)]
pub struct PostgresRefreshTokenStore {
    db: Database,
}

impl fmt::Debug for PostgresRefreshTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresRefreshTokenStore")
            .finish_non_exhaustive()
    }
}

impl PostgresRefreshTokenStore {
    /// Creates a store over `db` (call [`ensure_auth_schema`] first).
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }

    /// Deletes refresh tokens expired at the current Unix time; returns how
    /// many rows were removed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the query fails.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes refresh tokens expired at `now_secs` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the query fails.
    pub async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_refresh_tokens WHERE expires_at <= $1",
                vec![Value::from(to_i64(now_secs, "now_secs")?)],
            ))
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }
}

#[async_trait]
impl RefreshTokenStore for PostgresRefreshTokenStore {
    async fn insert(&self, record: RefreshTokenRecord) -> Result<(), AuthError> {
        let roles = serde_json::to_string(&record.roles).map_err(|error| {
            AuthError::Store(format!("refresh token roles encode failed: {error}"))
        })?;
        let scopes = serde_json::to_string(&record.scopes).map_err(|error| {
            AuthError::Store(format!("refresh token scopes encode failed: {error}"))
        })?;
        let consumed_at = record
            .consumed_at
            .map(|value| to_i64(value, "consumed_at"))
            .transpose()?;
        let revoked_at = record
            .revoked_at
            .map(|value| to_i64(value, "revoked_at"))
            .transpose()?;
        let result = self
            .db
            .connection()
            .execute(statement(
                "INSERT INTO sefir_refresh_tokens \
                 (token_hash, family_id, subject, roles, scopes, created_at, expires_at, \
                  consumed_at, replaced_by, revoked_at, session_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 ON CONFLICT DO NOTHING",
                vec![
                    Value::from(record.token_hash.as_str()),
                    Value::from(record.family_id.as_str()),
                    Value::from(record.subject.as_str()),
                    Value::from(roles.as_str()),
                    Value::from(scopes.as_str()),
                    Value::from(to_i64(record.created_at, "created_at")?),
                    Value::from(to_i64(record.expires_at, "expires_at")?),
                    optional_i64(consumed_at),
                    optional_text(record.replaced_by.as_deref()),
                    optional_i64(revoked_at),
                    optional_text(record.session_id.as_deref()),
                ],
            ))
            .await
            .map_err(store_error)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::Store(
                "refresh token hash already exists".to_owned(),
            ));
        }
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<RefreshTokenRecord>, AuthError> {
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT token_hash, family_id, subject, roles, scopes, created_at, \
                 expires_at, consumed_at, replaced_by, revoked_at, session_id \
                 FROM sefir_refresh_tokens WHERE token_hash = $1",
                vec![Value::from(token_hash)],
            ))
            .await
            .map_err(store_error)?;
        row.as_ref().map(parse_refresh).transpose()
    }

    async fn consume(
        &self,
        token_hash: &str,
        consumed_at: u64,
        replaced_by: &str,
    ) -> Result<bool, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "UPDATE sefir_refresh_tokens SET consumed_at = $2, replaced_by = $3 \
                 WHERE token_hash = $1 AND consumed_at IS NULL AND revoked_at IS NULL",
                vec![
                    Value::from(token_hash),
                    Value::from(to_i64(consumed_at, "consumed_at")?),
                    Value::from(replaced_by),
                ],
            ))
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn revoke_family(&self, family_id: &str, revoked_at: u64) -> Result<usize, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "UPDATE sefir_refresh_tokens SET revoked_at = $2 \
                 WHERE family_id = $1 AND revoked_at IS NULL",
                vec![
                    Value::from(family_id),
                    Value::from(to_i64(revoked_at, "revoked_at")?),
                ],
            ))
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }

    async fn revoke(&self, token_hash: &str, revoked_at: u64) -> Result<bool, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "UPDATE sefir_refresh_tokens SET revoked_at = $2 \
                 WHERE token_hash = $1 AND revoked_at IS NULL",
                vec![
                    Value::from(token_hash),
                    Value::from(to_i64(revoked_at, "revoked_at")?),
                ],
            ))
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn family_session_ids(&self, family_id: &str) -> Result<Vec<String>, AuthError> {
        let rows = self
            .db
            .connection()
            .query_all(statement(
                "SELECT DISTINCT session_id FROM sefir_refresh_tokens \
                 WHERE family_id = $1 AND session_id IS NOT NULL ORDER BY session_id",
                vec![Value::from(family_id)],
            ))
            .await
            .map_err(store_error)?;
        rows.iter()
            .map(|row| row_string(row, "session_id"))
            .collect()
    }

    async fn list(&self) -> Result<Vec<RefreshTokenRecord>, AuthError> {
        let rows = self
            .db
            .connection()
            .query_all(statement(
                "SELECT token_hash, family_id, subject, roles, scopes, created_at, \
                 expires_at, consumed_at, replaced_by, revoked_at, session_id \
                 FROM sefir_refresh_tokens ORDER BY created_at ASC, token_hash ASC",
                Vec::new(),
            ))
            .await
            .map_err(store_error)?;
        rows.iter().map(parse_refresh).collect()
    }
}

/// PostgreSQL-backed [`ApiKeyStore`].
#[derive(Clone)]
pub struct PostgresApiKeyStore {
    db: Database,
}

impl fmt::Debug for PostgresApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresApiKeyStore")
            .finish_non_exhaustive()
    }
}

impl PostgresApiKeyStore {
    /// Creates a store over `db` (call [`ensure_auth_schema`] first).
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }

    /// Deletes API keys with an expiry at or before the current Unix time;
    /// returns how many rows were removed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the query fails.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes API keys expired at `now_secs` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the query fails.
    pub async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_api_keys \
                 WHERE expires_at IS NOT NULL AND expires_at <= $1",
                vec![Value::from(to_i64(now_secs, "now_secs")?)],
            ))
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }
}

#[async_trait]
impl ApiKeyStore for PostgresApiKeyStore {
    async fn insert(&self, record: ApiKeyRecord) -> Result<(), AuthError> {
        let roles = serde_json::to_string(&record.roles)
            .map_err(|error| AuthError::Store(format!("API key roles encode failed: {error}")))?;
        let scopes = serde_json::to_string(&record.scopes)
            .map_err(|error| AuthError::Store(format!("API key scopes encode failed: {error}")))?;
        let expires_at = record
            .expires_at
            .map(|value| to_i64(value, "expires_at"))
            .transpose()?;
        let result = self
            .db
            .connection()
            .execute(statement(
                "INSERT INTO sefir_api_keys \
                 (id, key_hash, subject, roles, scopes, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (id) DO NOTHING",
                vec![
                    Value::from(record.id.as_str()),
                    Value::from(record.key_hash.as_str()),
                    Value::from(record.subject.as_str()),
                    Value::from(roles.as_str()),
                    Value::from(scopes.as_str()),
                    Value::from(to_i64(record.created_at, "created_at")?),
                    optional_i64(expires_at),
                ],
            ))
            .await
            .map_err(store_error)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::Store("API key id already exists".to_owned()));
        }
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<ApiKeyRecord>, AuthError> {
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT id, key_hash, subject, roles, scopes, created_at, expires_at \
                 FROM sefir_api_keys WHERE id = $1",
                vec![Value::from(id)],
            ))
            .await
            .map_err(store_error)?;
        row.as_ref().map(parse_api_key).transpose()
    }

    async fn delete(&self, id: &str) -> Result<bool, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_api_keys WHERE id = $1",
                vec![Value::from(id)],
            ))
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn list(&self) -> Result<Vec<ApiKeyRecord>, AuthError> {
        let rows = self
            .db
            .connection()
            .query_all(statement(
                "SELECT id, key_hash, subject, roles, scopes, created_at, expires_at \
                 FROM sefir_api_keys ORDER BY created_at ASC, id ASC",
                Vec::new(),
            ))
            .await
            .map_err(store_error)?;
        rows.iter().map(parse_api_key).collect()
    }
}

/// PostgreSQL-backed [`MfaChallengeStore`] with atomic delete-returning
/// consumption and advisory-lock-serialized capacity checks.
#[derive(Clone)]
pub struct PostgresMfaChallengeStore {
    db: Database,
    max_pending: usize,
}

impl fmt::Debug for PostgresMfaChallengeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresMfaChallengeStore")
            .field("max_pending", &self.max_pending)
            .finish_non_exhaustive()
    }
}

impl PostgresMfaChallengeStore {
    /// Creates a store over `db` with a 100,000 pending-challenge cap.
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self {
            db,
            max_pending: DEFAULT_MAX_PENDING_MFA_CHALLENGES,
        }
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }

    /// Sets the maximum number of unexpired pending challenges; inserts at or
    /// above the limit fail closed with [`AuthError::Mfa`].
    #[must_use]
    pub fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    /// Deletes challenges expired at or before the current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] when the query fails.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }
}

#[async_trait]
impl MfaChallengeStore for PostgresMfaChallengeStore {
    async fn insert(
        &self,
        token_hash: &str,
        challenge: MfaChallenge,
        now_secs: u64,
    ) -> Result<(), AuthError> {
        let now = to_i64(now_secs, "now_secs")?;
        let expires_at = to_i64(challenge.expires_at, "expires_at")?;
        let roles = serde_json::to_string(&challenge.roles)
            .map_err(|error| AuthError::Store(format!("MFA roles encode failed: {error}")))?;
        let tx = self.db.connection().begin().await.map_err(store_error)?;
        tx.query_one(statement(
            "SELECT pg_advisory_xact_lock($1)",
            vec![Value::from(MFA_CHALLENGE_LOCK_KEY)],
        ))
        .await
        .map_err(store_error)?;
        tx.execute(statement(
            "DELETE FROM sefir_mfa_challenges WHERE expires_at <= $1",
            vec![Value::from(now)],
        ))
        .await
        .map_err(store_error)?;
        let duplicate = tx
            .query_one(statement(
                "SELECT 1 AS present FROM sefir_mfa_challenges WHERE token_hash = $1",
                vec![Value::from(token_hash)],
            ))
            .await
            .map_err(store_error)?;
        if duplicate.is_some() {
            let _ = tx.rollback().await;
            return Err(AuthError::Store(
                "MFA challenge token hash already exists".to_owned(),
            ));
        }
        let row = tx
            .query_one(statement(
                "SELECT COUNT(*) AS count FROM sefir_mfa_challenges",
                Vec::new(),
            ))
            .await
            .map_err(store_error)?
            .ok_or_else(|| AuthError::Store("MFA capacity count returned no row".to_owned()))?;
        let count: i64 = row.try_get("", "count").map_err(store_error)?;
        if usize::try_from(count).unwrap_or(usize::MAX) >= self.max_pending {
            let _ = tx.rollback().await;
            return Err(AuthError::Mfa(
                "too many pending MFA challenges; retry later".to_owned(),
            ));
        }
        let result = tx
            .execute(statement(
                "INSERT INTO sefir_mfa_challenges (token_hash, subject, roles, expires_at) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (token_hash) DO NOTHING",
                vec![
                    Value::from(token_hash),
                    Value::from(challenge.subject.as_str()),
                    Value::from(roles.as_str()),
                    Value::from(expires_at),
                ],
            ))
            .await
            .map_err(store_error)?;
        if result.rows_affected() == 0 {
            let _ = tx.rollback().await;
            return Err(AuthError::Store(
                "MFA challenge token hash already exists".to_owned(),
            ));
        }
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    async fn consume(
        &self,
        token_hash: &str,
        now_secs: u64,
    ) -> Result<Option<MfaChallenge>, AuthError> {
        let row = self
            .db
            .connection()
            .query_one(statement(
                "DELETE FROM sefir_mfa_challenges WHERE token_hash = $1 \
                 RETURNING subject, roles, expires_at",
                vec![Value::from(token_hash)],
            ))
            .await
            .map_err(store_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let expires: i64 = row.try_get("", "expires_at").map_err(store_error)?;
        let expires_at = to_u64(expires, "expires_at")?;
        if expires_at <= now_secs {
            return Ok(None);
        }
        let subject: String = row.try_get("", "subject").map_err(store_error)?;
        let roles_encoded: String = row.try_get("", "roles").map_err(store_error)?;
        let roles = serde_json::from_str(&roles_encoded)
            .map_err(|error| AuthError::Store(format!("MFA roles decode failed: {error}")))?;
        Ok(Some(MfaChallenge {
            subject,
            roles,
            expires_at,
        }))
    }

    async fn pending_count(&self, now_secs: u64) -> Result<usize, AuthError> {
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT COUNT(*) AS count FROM sefir_mfa_challenges WHERE expires_at > $1",
                vec![Value::from(to_i64(now_secs, "now_secs")?)],
            ))
            .await
            .map_err(store_error)?
            .ok_or_else(|| AuthError::Store("MFA pending count returned no row".to_owned()))?;
        let count: i64 = row.try_get("", "count").map_err(store_error)?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_mfa_challenges WHERE expires_at <= $1",
                vec![Value::from(to_i64(now_secs, "now_secs")?)],
            ))
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }
}

/// PostgreSQL-backed [`RecentAuthStore`] sharing recent re-authentication
/// windows across instances.
#[derive(Clone)]
pub struct PostgresRecentAuth {
    db: Database,
    ttl_secs: u64,
}

impl fmt::Debug for PostgresRecentAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresRecentAuth")
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

impl PostgresRecentAuth {
    /// Creates a store over `db` with the given freshness window.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `ttl` is zero or exceeds `i64::MAX`
    /// seconds.
    pub fn new(db: Database, ttl: Duration) -> Result<Self, AuthError> {
        if ttl.is_zero() || ttl.as_secs() > i64::MAX as u64 {
            return Err(AuthError::Config(
                "recent auth ttl must be positive and fit in i64 seconds".to_owned(),
            ));
        }
        Ok(Self {
            db,
            ttl_secs: ttl.as_secs(),
        })
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }

    /// Marks `session_id` fresh at `now`, returning its expiry Unix timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid inputs or
    /// [`AuthError::Store`] on database failure.
    pub async fn mark_at(&self, session_id: &str, now: SystemTime) -> Result<u64, AuthError> {
        if session_id.is_empty() || session_id.len() > 256 {
            return Err(AuthError::Config(
                "recent authentication session id must be 1..=256 bytes".to_owned(),
            ));
        }
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let expires_at = now_secs.saturating_add(self.ttl_secs);
        self.db
            .connection()
            .execute(statement(
                "INSERT INTO sefir_recent_auth (session_id, expires_at) VALUES ($1, $2) \
                 ON CONFLICT (session_id) DO UPDATE SET expires_at = EXCLUDED.expires_at",
                vec![
                    Value::from(session_id),
                    Value::from(to_i64(expires_at, "expires_at")?),
                ],
            ))
            .await
            .map_err(store_error)?;
        Ok(expires_at)
    }

    /// Returns whether `session_id` is fresh at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on database failure.
    pub async fn is_fresh_at(&self, session_id: &str, now: SystemTime) -> Result<bool, AuthError> {
        if session_id.is_empty() || session_id.len() > 256 {
            return Ok(false);
        }
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT 1 AS fresh FROM sefir_recent_auth \
                 WHERE session_id = $1 AND expires_at > $2",
                vec![
                    Value::from(session_id),
                    Value::from(to_i64(now_secs, "now_secs")?),
                ],
            ))
            .await
            .map_err(store_error)?;
        Ok(row.is_some())
    }

    /// Clears freshness for `session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on database failure.
    pub async fn revoke(&self, session_id: &str) -> Result<(), AuthError> {
        if session_id.is_empty() || session_id.len() > 256 {
            return Ok(());
        }
        self.db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_recent_auth WHERE session_id = $1",
                vec![Value::from(session_id)],
            ))
            .await
            .map_err(store_error)?;
        Ok(())
    }

    /// Deletes freshness windows expired at or before the current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on database failure.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes freshness windows expired at or before `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on database failure.
    pub async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_recent_auth WHERE expires_at <= $1",
                vec![Value::from(to_i64(now_secs, "now_secs")?)],
            ))
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }
}

#[async_trait]
impl RecentAuthStore for PostgresRecentAuth {
    async fn mark(&self, session_id: &str) -> Result<u64, AuthError> {
        self.mark_at(session_id, SystemTime::now()).await
    }

    async fn is_fresh(&self, session_id: &str) -> Result<bool, AuthError> {
        self.is_fresh_at(session_id, SystemTime::now()).await
    }

    async fn revoke(&self, session_id: &str) -> Result<(), AuthError> {
        PostgresRecentAuth::revoke(self, session_id).await
    }
}

/// PostgreSQL-backed [`LoginThrottle`] sharing per-account failure counts and
/// lockouts across instances.
///
/// Account identifiers are normalized (trim + lowercase) and SHA-256 hashed
/// under a fixed domain before keying rows. Time comes from the database clock
/// and mutations for a single account are serialized with a transaction-scoped
/// advisory lock, so instances do not race lockout updates.
#[derive(Clone)]
pub struct PostgresLoginLimiter {
    db: Database,
    config: LoginLimiterConfig,
}

impl fmt::Debug for PostgresLoginLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresLoginLimiter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl PostgresLoginLimiter {
    /// Creates a limiter over `db` with `config`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for zero thresholds/durations.
    pub fn new(db: Database, config: LoginLimiterConfig) -> Result<Self, AuthError> {
        config.validate()?;
        Ok(Self { db, config })
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }

    fn account_key(account: &str) -> String {
        let normalized = account.trim().to_lowercase();
        let mut input = Vec::with_capacity(LOGIN_KEY_DOMAIN.len() + normalized.len());
        input.extend_from_slice(LOGIN_KEY_DOMAIN);
        input.extend_from_slice(normalized.as_bytes());
        sha256_token(&input)
    }

    fn expires_at(&self, now: i64) -> Result<i64, AuthError> {
        let ttl = self
            .config
            .failure_window
            .as_secs()
            .max(self.config.lockout.as_secs())
            .saturating_add(1);
        now.checked_add(to_i64(ttl, "login throttle ttl")?)
            .ok_or_else(|| AuthError::Store("login throttle expiry overflows BIGINT".to_owned()))
    }

    fn decision(&self, row: Option<(i64, i64)>) -> Result<LoginDecision, AuthError> {
        let Some((locked_until, now)) = row else {
            return Ok(LoginDecision::Allowed);
        };
        if locked_until > now {
            let retry = u64::try_from(locked_until.saturating_sub(now))
                .unwrap_or(1)
                .max(1);
            return Ok(LoginDecision::Throttled {
                retry_after_secs: retry,
            });
        }
        Ok(LoginDecision::Allowed)
    }

    async fn check_at(&self, account: &str, now: i64) -> Result<LoginDecision, AuthError> {
        let key = Self::account_key(account);
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT locked_until FROM sefir_login_throttles WHERE account_hash = $1",
                vec![Value::from(key)],
            ))
            .await
            .map_err(store_error)?;
        let row = match row {
            Some(row) => {
                let locked_until: i64 = row.try_get("", "locked_until").map_err(store_error)?;
                Some((locked_until, now))
            }
            None => None,
        };
        self.decision(row)
    }

    async fn record_failure_at(&self, account: &str, now: i64) -> Result<(), AuthError> {
        let key = Self::account_key(account);
        let tx = self.db.connection().begin().await.map_err(store_error)?;
        tx.query_one(statement(
            "SELECT pg_advisory_xact_lock($1, hashtext($2))",
            vec![Value::from(LOGIN_LOCK_NAMESPACE), Value::from(key.as_str())],
        ))
        .await
        .map_err(store_error)?;
        let existing = tx
            .query_one(statement(
                "SELECT failures, window_start, locked_until FROM sefir_login_throttles \
                 WHERE account_hash = $1 FOR UPDATE",
                vec![Value::from(key.as_str())],
            ))
            .await
            .map_err(store_error)?;
        let (mut failures, mut window_start, mut locked_until) = match existing {
            Some(row) => {
                let failures: i32 = row.try_get("", "failures").map_err(store_error)?;
                let window_start: i64 = row.try_get("", "window_start").map_err(store_error)?;
                let locked_until: i64 = row.try_get("", "locked_until").map_err(store_error)?;
                (
                    u32::try_from(failures).unwrap_or(0),
                    window_start,
                    locked_until,
                )
            }
            None => (0, now, 0),
        };
        if locked_until > now {
            tx.commit().await.map_err(store_error)?;
            return Ok(());
        }
        if locked_until != 0 {
            // Lockout elapsed: start a fresh window and count this failure.
            failures = 0;
            window_start = now;
            locked_until = 0;
        }
        let failure_window = to_i64(
            self.config.failure_window.as_secs().max(1),
            "failure_window",
        )?;
        let lockout = to_i64(self.config.lockout.as_secs().max(1), "lockout")?;
        if now.saturating_sub(window_start) >= failure_window {
            failures = 0;
            window_start = now;
        }
        failures = failures.saturating_add(1);
        if failures >= self.config.max_failures {
            locked_until = now
                .checked_add(lockout)
                .ok_or_else(|| AuthError::Store("login lockout overflows BIGINT".to_owned()))?;
            window_start = now;
        }
        let failures_i32 = i32::try_from(failures).unwrap_or(i32::MAX);
        let expires_at = self.expires_at(now)?;
        tx.execute(statement(
            "INSERT INTO sefir_login_throttles \
             (account_hash, failures, window_start, locked_until, expires_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (account_hash) DO UPDATE SET \
               failures = EXCLUDED.failures, \
               window_start = EXCLUDED.window_start, \
               locked_until = EXCLUDED.locked_until, \
               expires_at = EXCLUDED.expires_at",
            vec![
                Value::from(key.as_str()),
                Value::from(failures_i32),
                Value::from(window_start),
                Value::from(locked_until),
                Value::from(expires_at),
            ],
        ))
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(())
    }

    /// Clears failures and lockout for `account`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on database failure.
    pub async fn record_success(&self, account: &str) -> Result<(), AuthError> {
        let key = Self::account_key(account);
        self.db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_login_throttles WHERE account_hash = $1",
                vec![Value::from(key)],
            ))
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn now_secs(&self) -> Result<i64, AuthError> {
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT FLOOR(EXTRACT(EPOCH FROM NOW()))::BIGINT AS now",
                Vec::new(),
            ))
            .await
            .map_err(store_error)?
            .ok_or_else(|| AuthError::Store("database clock query returned no row".to_owned()))?;
        row.try_get("", "now").map_err(store_error)
    }

    /// Deletes throttle rows expired at or before the database current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on database failure.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        let now = self.now_secs().await?;
        self.purge_expired_at_secs(now).await
    }

    async fn purge_expired_at_secs(&self, now: i64) -> Result<usize, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_login_throttles WHERE expires_at <= $1",
                vec![Value::from(now)],
            ))
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }
}

#[async_trait]
impl LoginThrottle for PostgresLoginLimiter {
    async fn check(&self, account: &str) -> Result<LoginDecision, AuthError> {
        let now = self.now_secs().await?;
        self.check_at(account, now).await
    }

    async fn record_failure(&self, account: &str) -> Result<(), AuthError> {
        let now = self.now_secs().await?;
        self.record_failure_at(account, now).await
    }

    async fn record_success(&self, account: &str) -> Result<(), AuthError> {
        PostgresLoginLimiter::record_success(self, account).await
    }
}

fn parse_mfa_factor(row: &QueryResult) -> Result<MfaFactorRecord, AuthError> {
    Ok(MfaFactorRecord {
        subject: row_string(row, "subject")?,
        sealed_secret: row_string(row, "sealed_secret")?,
        last_used_step: row_optional_u64(row, "last_used_step")?,
        recovery_hashes: row_string_list(row, "recovery_hashes", "MFA factor")?,
        enrolled_at: row_u64(row, "enrolled_at")?,
    })
}

/// PostgreSQL-backed [`MfaFactorStore`] using `sefir_mfa_factors`.
#[derive(Clone)]
pub struct PostgresMfaFactorStore {
    db: Database,
}

impl fmt::Debug for PostgresMfaFactorStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresMfaFactorStore")
            .finish_non_exhaustive()
    }
}

impl PostgresMfaFactorStore {
    /// Creates a store over `db` (call [`ensure_auth_schema`] first).
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }
}

#[async_trait]
impl MfaFactorStore for PostgresMfaFactorStore {
    async fn create(&self, record: MfaFactorRecord) -> Result<(), AuthError> {
        let hashes = serde_json::to_string(&record.recovery_hashes).map_err(|error| {
            AuthError::Store(format!("MFA recovery hashes encode failed: {error}"))
        })?;
        let last_step = record
            .last_used_step
            .map(|value| to_i64(value, "last_used_step"))
            .transpose()?;
        let result = self
            .db
            .connection()
            .execute(statement(
                "INSERT INTO sefir_mfa_factors \
                 (subject, sealed_secret, last_used_step, recovery_hashes, enrolled_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (subject) DO NOTHING",
                vec![
                    Value::from(record.subject.as_str()),
                    Value::from(record.sealed_secret.as_str()),
                    optional_i64(last_step),
                    Value::from(hashes.as_str()),
                    Value::from(to_i64(record.enrolled_at, "enrolled_at")?),
                ],
            ))
            .await
            .map_err(store_error)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::Store("MFA factor already exists".to_owned()));
        }
        Ok(())
    }

    async fn get(&self, subject: &str) -> Result<Option<MfaFactorRecord>, AuthError> {
        let row = self
            .db
            .connection()
            .query_one(statement(
                "SELECT subject, sealed_secret, last_used_step, recovery_hashes, enrolled_at \
                 FROM sefir_mfa_factors WHERE subject = $1",
                vec![Value::from(subject)],
            ))
            .await
            .map_err(store_error)?;
        row.as_ref().map(parse_mfa_factor).transpose()
    }

    async fn advance_step(
        &self,
        subject: &str,
        expected: Option<u64>,
        new_step: u64,
    ) -> Result<bool, AuthError> {
        let expected = expected
            .map(|value| to_i64(value, "last_used_step"))
            .transpose()?;
        let new_step = to_i64(new_step, "new_step")?;
        let result = self
            .db
            .connection()
            .execute(statement(
                "UPDATE sefir_mfa_factors SET last_used_step = $3 \
                 WHERE subject = $1 \
                   AND last_used_step IS NOT DISTINCT FROM $2 \
                   AND $3 > COALESCE(last_used_step, -1)",
                vec![
                    Value::from(subject),
                    optional_i64(expected),
                    Value::from(new_step),
                ],
            ))
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn consume_recovery_hash(&self, subject: &str, hash: &str) -> Result<bool, AuthError> {
        let tx = self.db.connection().begin().await.map_err(store_error)?;
        let row = tx
            .query_one(statement(
                "SELECT recovery_hashes FROM sefir_mfa_factors \
                 WHERE subject = $1 FOR UPDATE",
                vec![Value::from(subject)],
            ))
            .await
            .map_err(store_error)?;
        let Some(row) = row else {
            tx.commit().await.map_err(store_error)?;
            return Ok(false);
        };
        let encoded: String = row.try_get("", "recovery_hashes").map_err(store_error)?;
        let mut hashes: Vec<String> = serde_json::from_str(&encoded)
            .map_err(|error| AuthError::Store(format!("MFA hashes decode failed: {error}")))?;
        let position = hashes
            .iter()
            .position(|stored| crate::crypto::constant_time_eq(stored.as_bytes(), hash.as_bytes()));
        let Some(position) = position else {
            tx.commit().await.map_err(store_error)?;
            return Ok(false);
        };
        hashes.remove(position);
        let updated = serde_json::to_string(&hashes)
            .map_err(|error| AuthError::Store(format!("MFA hashes encode failed: {error}")))?;
        tx.execute(statement(
            "UPDATE sefir_mfa_factors SET recovery_hashes = $2 WHERE subject = $1",
            vec![Value::from(subject), Value::from(updated.as_str())],
        ))
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(true)
    }

    async fn delete(&self, subject: &str) -> Result<bool, AuthError> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_mfa_factors WHERE subject = $1",
                vec![Value::from(subject)],
            ))
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn list(&self) -> Result<Vec<MfaFactorRecord>, AuthError> {
        let rows = self
            .db
            .connection()
            .query_all(statement(
                "SELECT subject, sealed_secret, last_used_step, recovery_hashes, enrolled_at \
                 FROM sefir_mfa_factors ORDER BY subject ASC",
                Vec::new(),
            ))
            .await
            .map_err(store_error)?;
        rows.iter().map(parse_mfa_factor).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn database_url() -> Option<String> {
        std::env::var("DATABASE_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())
    }

    fn session_record(id: &str) -> SessionRecord {
        SessionRecord {
            id: id.to_owned(),
            subject: "user-1".to_owned(),
            roles: vec!["member".to_owned()],
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            last_seen_at: 1_700_000_000,
            idle_expires_at: 1_700_001_800,
            absolute_expires_at: 1_700_043_200,
            csrf_hash: "csrf-hash".to_owned(),
        }
    }

    fn refresh_record(token_hash: &str, family_id: &str, session_id: &str) -> RefreshTokenRecord {
        RefreshTokenRecord {
            token_hash: token_hash.to_owned(),
            family_id: family_id.to_owned(),
            subject: "user-1".to_owned(),
            roles: Vec::new(),
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            consumed_at: None,
            replaced_by: None,
            revoked_at: None,
            session_id: Some(session_id.to_owned()),
        }
    }

    fn api_key_record(id: &str) -> ApiKeyRecord {
        ApiKeyRecord {
            id: id.to_owned(),
            key_hash: "hash".to_owned(),
            subject: "service-1".to_owned(),
            roles: vec!["viewer".to_owned()],
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            expires_at: Some(1_700_100_000),
        }
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL pointing at a disposable PostgreSQL database"]
    async fn postgres_stores_roundtrip_and_atomic_operations() {
        let Some(url) = database_url() else {
            return;
        };
        let db = Database::connect(&url).await.expect("connect postgres");
        ensure_auth_schema(&db).await.expect("schema");
        ensure_auth_schema(&db).await.expect("schema idempotent");
        for table in ["sefir_sessions", "sefir_refresh_tokens", "sefir_api_keys"] {
            db.connection()
                .execute_unprepared(&format!("DELETE FROM {table}"))
                .await
                .expect("clean table");
        }

        // Sessions
        let sessions = PostgresSessionStore::new(db.clone());
        sessions
            .insert("hash-1", session_record("session-1"))
            .await
            .expect("insert session");
        assert!(
            sessions
                .insert("hash-1", session_record("session-x"))
                .await
                .is_err()
        );
        let loaded = sessions.get("hash-1").await.expect("get").expect("session");
        assert_eq!(loaded.id, "session-1");
        assert_eq!(loaded.roles, vec!["member".to_owned()]);
        sessions
            .touch("hash-1", 1_700_000_050, 1_700_001_850)
            .await
            .expect("touch");
        let touched = sessions.get("hash-1").await.expect("get").expect("session");
        assert_eq!(touched.last_seen_at, 1_700_000_050);
        assert_eq!(touched.idle_expires_at, 1_700_001_850);
        assert_eq!(sessions.list().await.expect("list").len(), 1);
        assert!(
            sessions
                .delete_by_id("session-1")
                .await
                .expect("delete by id")
        );
        assert!(sessions.get("hash-1").await.expect("get").is_none());
        assert!(!sessions.delete("hash-1").await.expect("delete missing"));
        let mut old_session = session_record("session-old");
        old_session.created_at = 1_600_000_000;
        old_session.idle_expires_at = 1_600_000_100;
        old_session.absolute_expires_at = 1_600_000_200;
        sessions
            .insert("hash-old", old_session)
            .await
            .expect("insert old session");
        assert_eq!(
            sessions
                .purge_expired_at(1_700_000_000)
                .await
                .expect("purge sessions"),
            1
        );
        assert!(sessions.list().await.expect("list").is_empty());

        // Refresh tokens
        let refresh = PostgresRefreshTokenStore::new(db.clone());
        refresh
            .insert(refresh_record("token-a", "family-1", "session-a"))
            .await
            .expect("insert refresh");
        refresh
            .insert(refresh_record("token-b", "family-1", "session-b"))
            .await
            .expect("insert refresh");
        assert!(
            refresh
                .insert(refresh_record("token-b", "family-1", "session-b"))
                .await
                .is_err()
        );
        assert!(
            refresh
                .consume("token-a", 1_700_000_030, "token-b")
                .await
                .expect("consume")
        );
        assert!(
            !refresh
                .consume("token-a", 1_700_000_040, "token-b")
                .await
                .expect("consume replay")
        );
        let consumed = refresh.get("token-a").await.expect("get").expect("record");
        assert_eq!(consumed.consumed_at, Some(1_700_000_030));
        assert_eq!(consumed.replaced_by.as_deref(), Some("token-b"));
        assert!(consumed.roles.is_empty());
        assert_eq!(
            refresh
                .family_session_ids("family-1")
                .await
                .expect("family sessions"),
            vec!["session-a".to_owned(), "session-b".to_owned()]
        );
        assert_eq!(
            refresh
                .revoke_family("family-1", 1_700_000_060)
                .await
                .expect("revoke family"),
            2
        );
        let revoked = refresh.get("token-b").await.expect("get").expect("record");
        assert_eq!(revoked.revoked_at, Some(1_700_000_060));
        assert_eq!(refresh.list().await.expect("list").len(), 2);
        assert!(
            !refresh
                .revoke("token-b", 1_700_000_070)
                .await
                .expect("revoke")
        );
        assert!(
            !refresh
                .revoke("missing", 1_700_000_070)
                .await
                .expect("revoke missing")
        );
        let mut old_refresh = refresh_record("token-old", "family-old", "session-old");
        old_refresh.expires_at = 1_600_000_100;
        refresh
            .insert(old_refresh)
            .await
            .expect("insert old refresh");
        assert_eq!(
            refresh
                .purge_expired_at(1_700_000_000)
                .await
                .expect("purge refresh"),
            1
        );
        assert!(refresh.get("token-old").await.expect("get").is_none());
        assert!(
            refresh
                .family_session_ids("family-old")
                .await
                .expect("old family sessions")
                .is_empty()
        );
        assert_eq!(refresh.list().await.expect("list").len(), 2);

        // API keys
        let keys = PostgresApiKeyStore::new(db.clone());
        keys.insert(api_key_record("key-1"))
            .await
            .expect("insert key");
        assert!(keys.insert(api_key_record("key-1")).await.is_err());
        let loaded = keys.get("key-1").await.expect("get").expect("key");
        assert_eq!(loaded.subject, "service-1");
        assert_eq!(loaded.expires_at, Some(1_700_100_000));
        assert_eq!(keys.list().await.expect("list").len(), 1);
        assert!(keys.delete("key-1").await.expect("delete"));
        assert!(!keys.delete("key-1").await.expect("delete missing"));
        assert!(keys.list().await.expect("list").is_empty());
        let mut old_key = api_key_record("key-old");
        old_key.expires_at = Some(1_600_000_100);
        keys.insert(old_key).await.expect("insert old key");
        assert_eq!(
            keys.purge_expired_at(1_700_000_000)
                .await
                .expect("purge keys"),
            1
        );
        assert!(keys.get("key-old").await.expect("get").is_none());

        for table in ["sefir_sessions", "sefir_refresh_tokens", "sefir_api_keys"] {
            db.connection()
                .execute_unprepared(&format!("DELETE FROM {table}"))
                .await
                .expect("clean table");
        }
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL pointing at a disposable PostgreSQL database"]
    async fn postgres_mfa_challenge_store_is_atomic_and_capacity_bounded() {
        let Some(url) = database_url() else {
            return;
        };
        let db = Database::connect(&url).await.expect("connect postgres");
        ensure_auth_schema(&db).await.expect("schema");
        db.connection()
            .execute_unprepared("DELETE FROM sefir_mfa_challenges")
            .await
            .expect("clean table");
        let store = PostgresMfaChallengeStore::new(db.clone()).with_max_pending(2);
        let other = PostgresMfaChallengeStore::new(db.clone()).with_max_pending(2);
        let now = 1_700_000_000;
        let challenge = |subject: &str, expires_at: u64| MfaChallenge {
            subject: subject.to_owned(),
            roles: vec!["member".to_owned()],
            expires_at,
        };
        store
            .insert("hash-1", challenge("user-1", now + 60), now)
            .await
            .expect("insert one");
        other
            .insert("hash-2", challenge("user-2", now + 60), now)
            .await
            .expect("insert two");
        assert!(
            matches!(
                store
                    .insert("hash-3", challenge("user-3", now + 60), now)
                    .await,
                Err(AuthError::Mfa(_))
            ),
            "capacity must fail closed"
        );
        assert!(matches!(
            store
                .insert("hash-1", challenge("dup", now + 60), now)
                .await,
            Err(AuthError::Store(_))
        ));
        assert_eq!(other.pending_count(now).await.expect("count"), 2);

        // Atomic consume: only the first of two concurrent consumers wins.
        let (first, second) = tokio::join!(
            store.consume("hash-1", now + 1),
            other.consume("hash-1", now + 1)
        );
        let winners = [first.expect("consume one"), second.expect("consume two")];
        assert_eq!(winners.iter().filter(|entry| entry.is_some()).count(), 1);
        assert_eq!(
            store.consume("hash-1", now + 2).await.expect("replay"),
            None
        );
        assert_eq!(
            other
                .consume("hash-2", now + 60)
                .await
                .expect("expired boundary"),
            None,
            "expires_at == now is expired"
        );
        assert_eq!(store.pending_count(now).await.expect("count"), 0);

        store
            .insert("old", challenge("old", now), now.saturating_sub(10))
            .await
            .expect("insert expired");
        assert_eq!(store.purge_expired_at(now).await.expect("purge expired"), 1);
        assert_eq!(store.consume("old", now).await.expect("purged"), None);
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL pointing at a disposable PostgreSQL database"]
    async fn postgres_recent_auth_and_login_throttle_are_shared_and_atomic() {
        let Some(url) = database_url() else {
            return;
        };
        let db = Database::connect(&url).await.expect("connect postgres");
        ensure_auth_schema(&db).await.expect("schema");
        db.connection()
            .execute_unprepared("DELETE FROM sefir_recent_auth; DELETE FROM sefir_login_throttles")
            .await
            .expect("clean tables");

        // Recent-auth freshness windows.
        let recent =
            PostgresRecentAuth::new(db.clone(), Duration::from_secs(60)).expect("recent auth");
        let other = PostgresRecentAuth::new(db.clone(), Duration::from_secs(60))
            .expect("recent auth second");
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(!other.is_fresh_at("session-1", start).await.expect("fresh"));
        assert_eq!(
            recent.mark_at("session-1", start).await.expect("mark"),
            1_700_000_060
        );
        assert!(
            other
                .is_fresh_at("session-1", start + Duration::from_secs(59))
                .await
                .expect("fresh")
        );
        assert!(
            !other
                .is_fresh_at("session-1", start + Duration::from_secs(60))
                .await
                .expect("expired")
        );
        recent.revoke("session-1").await.expect("revoke");
        assert!(
            !recent
                .is_fresh_at("session-1", start)
                .await
                .expect("revoked")
        );
        recent.mark_at("old", start).await.expect("mark old");
        assert_eq!(
            recent.purge_expired_at(1_700_000_060).await.expect("purge"),
            1
        );
        assert!(matches!(
            PostgresRecentAuth::new(db.clone(), Duration::ZERO),
            Err(AuthError::Config(_))
        ));

        // Login throttle/lockout.
        let config = LoginLimiterConfig {
            max_failures: 3,
            failure_window: Duration::from_secs(60),
            lockout: Duration::from_secs(120),
        };
        let limiter = PostgresLoginLimiter::new(db.clone(), config).expect("limiter");
        let other = PostgresLoginLimiter::new(db.clone(), config).expect("limiter second");
        let now = limiter.now_secs().await.expect("db clock");
        assert_eq!(
            other
                .check_at("Alice@Example.com", now)
                .await
                .expect("check"),
            LoginDecision::Allowed
        );
        for _ in 0..3 {
            limiter
                .record_failure_at("alice@example.com", now)
                .await
                .expect("failure");
        }
        assert_eq!(
            other
                .check_at("  ALICE@example.com ", now + 10)
                .await
                .expect("check"),
            LoginDecision::Throttled {
                retry_after_secs: 110
            }
        );
        // Another account is unaffected; raw account names are not stored.
        assert_eq!(
            other.check_at("bob", now + 10).await.expect("check"),
            LoginDecision::Allowed
        );
        let raw = db
            .connection()
            .query_one(statement(
                "SELECT COUNT(*) AS count FROM sefir_login_throttles WHERE account_hash LIKE '%alice%'",
                Vec::new(),
            ))
            .await
            .expect("raw check")
            .expect("row");
        let raw_count: i64 = raw.try_get("", "count").expect("count");
        assert_eq!(raw_count, 0);
        // After lockout expiry the account is allowed and a failure starts a
        // fresh window; success clears state.
        assert_eq!(
            other
                .check_at("alice@example.com", now + 121)
                .await
                .expect("check"),
            LoginDecision::Allowed
        );
        other
            .record_failure_at("alice@example.com", now + 121)
            .await
            .expect("failure after lockout");
        assert_eq!(
            limiter
                .check_at("alice@example.com", now + 122)
                .await
                .expect("check"),
            LoginDecision::Allowed
        );
        other
            .record_success("alice@example.com")
            .await
            .expect("success");
        assert_eq!(
            other
                .check_at("alice@example.com", now + 122)
                .await
                .expect("check"),
            LoginDecision::Allowed
        );
        limiter
            .record_failure_at("bob", now)
            .await
            .expect("bob failure");
        assert_eq!(
            limiter
                .purge_expired_at_secs(now + 1_000)
                .await
                .expect("purge"),
            1
        );
    }

    #[tokio::test]
    #[ignore = "requires DATABASE_URL pointing at a disposable PostgreSQL database"]
    async fn postgres_mfa_factor_store_is_atomic_and_rejects_duplicates() {
        let Some(url) = database_url() else {
            return;
        };
        let db = Database::connect(&url).await.expect("connect postgres");
        ensure_auth_schema(&db).await.expect("schema");
        db.connection()
            .execute_unprepared("DELETE FROM sefir_mfa_factors WHERE subject = 'factor-pg-1'")
            .await
            .expect("clean");
        let store = PostgresMfaFactorStore::new(db.clone());
        let record = MfaFactorRecord {
            subject: "factor-pg-1".to_owned(),
            sealed_secret: "v2:1:sealed".to_owned(),
            last_used_step: None,
            recovery_hashes: vec!["hash-a".to_owned(), "hash-b".to_owned()],
            enrolled_at: 1_700_000_000,
        };
        store.create(record.clone()).await.expect("create");
        assert!(store.create(record.clone()).await.is_err());
        assert_eq!(
            store.get("factor-pg-1").await.expect("get"),
            Some(record.clone())
        );
        assert_eq!(store.list().await.expect("list").len(), 1);
        let (first, second) = tokio::join!(
            store.advance_step("factor-pg-1", None, 10),
            store.advance_step("factor-pg-1", None, 10)
        );
        assert_eq!(
            [first.expect("one"), second.expect("two")]
                .into_iter()
                .filter(|updated| *updated)
                .count(),
            1
        );
        assert!(
            !store
                .advance_step("factor-pg-1", Some(10), 10)
                .await
                .expect("same")
        );
        assert!(
            store
                .advance_step("factor-pg-1", Some(10), 11)
                .await
                .expect("newer")
        );
        assert!(
            store
                .consume_recovery_hash("factor-pg-1", "hash-a")
                .await
                .expect("consume")
        );
        assert!(
            !store
                .consume_recovery_hash("factor-pg-1", "hash-a")
                .await
                .expect("replay")
        );
        let after = store
            .get("factor-pg-1")
            .await
            .expect("get")
            .expect("record");
        assert_eq!(after.recovery_hashes, vec!["hash-b".to_owned()]);
        assert_eq!(after.last_used_step, Some(11));
        assert!(store.delete("factor-pg-1").await.expect("delete"));
        assert!(!store.delete("factor-pg-1").await.expect("missing"));
    }
}
