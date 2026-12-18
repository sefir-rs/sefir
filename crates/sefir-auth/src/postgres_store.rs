//! SQLx/PostgreSQL-backed implementations of the session, refresh-token, and
//! API-key stores.
//!
//! Reuses [`sefir_data::Database`]'s `AnyPool` (PostgreSQL driver installed by
//! `sefir-data`). Tables are `sefir_sessions`, `sefir_refresh_tokens`, and
//! `sefir_api_keys`; apply the embedded schema with [`ensure_auth_schema`] or
//! use `crates/sefir-auth/migrations-postgres/0001_auth_stores.sql` with
//! `Database::migrate`. Only hashes, public ids, role/scope JSON lists, and
//! Unix-second timestamps are stored; raw tokens/keys never reach SQL.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use sefir_data::Database;
use sefir_data::sqlx::any::AnyRow;
use sefir_data::sqlx::query::query;
use sefir_data::sqlx::query_scalar::query_scalar;
use sefir_data::sqlx::row::Row;

use crate::api_key::{ApiKeyRecord, ApiKeyStore};
use crate::error::AuthError;
use crate::refresh::{RefreshTokenRecord, RefreshTokenStore};
use crate::session::{SessionRecord, SessionStore};

/// Embedded PostgreSQL schema for the auth stores.
pub const AUTH_SCHEMA_SQL: &str = include_str!("../migrations-postgres/0001_auth_stores.sql");

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn store_error(error: sefir_data::sqlx::Error) -> AuthError {
    AuthError::Store(format!("PostgreSQL auth store error: {error}"))
}

fn to_i64(value: u64, field: &str) -> Result<i64, AuthError> {
    i64::try_from(value)
        .map_err(|_| AuthError::Store(format!("auth record field `{field}` exceeds BIGINT")))
}

fn to_u64(value: i64, field: &str) -> Result<u64, AuthError> {
    u64::try_from(value)
        .map_err(|_| AuthError::Store(format!("auth record field `{field}` is negative")))
}

fn row_u64(row: &AnyRow, field: &str) -> Result<u64, AuthError> {
    let value: i64 = row.try_get(field).map_err(store_error)?;
    to_u64(value, field)
}

fn row_optional_u64(row: &AnyRow, field: &str) -> Result<Option<u64>, AuthError> {
    let value: Option<i64> = row.try_get(field).map_err(store_error)?;
    value.map(|value| to_u64(value, field)).transpose()
}

fn row_string(row: &AnyRow, field: &str) -> Result<String, AuthError> {
    row.try_get(field).map_err(store_error)
}

fn row_string_list(row: &AnyRow, field: &str, kind: &str) -> Result<Vec<String>, AuthError> {
    let encoded = row_string(row, field)?;
    serde_json::from_str(&encoded)
        .map_err(|error| AuthError::Store(format!("{kind} record `{field}` is invalid: {error}")))
}

fn parse_session(row: &AnyRow) -> Result<SessionRecord, AuthError> {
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

fn parse_refresh(row: &AnyRow) -> Result<RefreshTokenRecord, AuthError> {
    Ok(RefreshTokenRecord {
        token_hash: row_string(row, "token_hash")?,
        family_id: row_string(row, "family_id")?,
        subject: row_string(row, "subject")?,
        roles: row_string_list(row, "roles", "refresh token")?,
        scopes: row_string_list(row, "scopes", "refresh token")?,
        created_at: row_u64(row, "created_at")?,
        expires_at: row_u64(row, "expires_at")?,
        consumed_at: row_optional_u64(row, "consumed_at")?,
        replaced_by: row.try_get("replaced_by").map_err(store_error)?,
        revoked_at: row_optional_u64(row, "revoked_at")?,
        session_id: row.try_get("session_id").map_err(store_error)?,
    })
}

fn parse_api_key(row: &AnyRow) -> Result<ApiKeyRecord, AuthError> {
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
/// [`AUTH_SCHEMA_SQL`] one by one.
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
    for statement in cleaned.split(';') {
        let statement = statement.trim();
        if statement.is_empty() {
            continue;
        }
        query(statement)
            .execute(db.pool())
            .await
            .map_err(|error| AuthError::Store(format!("auth schema migration failed: {error}")))?;
    }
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
        let result = query(
            "DELETE FROM sefir_sessions \
             WHERE idle_expires_at <= $1 OR absolute_expires_at <= $1",
        )
        .bind(to_i64(now_secs, "now_secs")?)
        .execute(self.db.pool())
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
        let result = query(
            "INSERT INTO sefir_sessions \
             (token_hash, id, subject, roles, scopes, created_at, last_seen_at, \
              idle_expires_at, absolute_expires_at, csrf_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT DO NOTHING",
        )
        .bind(token_hash)
        .bind(&record.id)
        .bind(&record.subject)
        .bind(roles)
        .bind(scopes)
        .bind(to_i64(record.created_at, "created_at")?)
        .bind(to_i64(record.last_seen_at, "last_seen_at")?)
        .bind(to_i64(record.idle_expires_at, "idle_expires_at")?)
        .bind(to_i64(record.absolute_expires_at, "absolute_expires_at")?)
        .bind(&record.csrf_hash)
        .execute(self.db.pool())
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
        let row = query(
            "SELECT id, subject, roles, scopes, created_at, last_seen_at, \
             idle_expires_at, absolute_expires_at, csrf_hash \
             FROM sefir_sessions WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(self.db.pool())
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
        query(
            "UPDATE sefir_sessions SET last_seen_at = $2, idle_expires_at = $3 \
             WHERE token_hash = $1",
        )
        .bind(token_hash)
        .bind(to_i64(last_seen_at, "last_seen_at")?)
        .bind(to_i64(idle_expires_at, "idle_expires_at")?)
        .execute(self.db.pool())
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn delete(&self, token_hash: &str) -> Result<bool, AuthError> {
        let result = query("DELETE FROM sefir_sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(self.db.pool())
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_by_id(&self, id: &str) -> Result<bool, AuthError> {
        let result = query("DELETE FROM sefir_sessions WHERE id = $1")
            .bind(id)
            .execute(self.db.pool())
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn list(&self) -> Result<Vec<SessionRecord>, AuthError> {
        let rows = query(
            "SELECT id, subject, roles, scopes, created_at, last_seen_at, \
             idle_expires_at, absolute_expires_at, csrf_hash \
             FROM sefir_sessions ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(self.db.pool())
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
        let result = query("DELETE FROM sefir_refresh_tokens WHERE expires_at <= $1")
            .bind(to_i64(now_secs, "now_secs")?)
            .execute(self.db.pool())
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
        let result = query(
            "INSERT INTO sefir_refresh_tokens \
             (token_hash, family_id, subject, roles, scopes, created_at, expires_at, \
              consumed_at, replaced_by, revoked_at, session_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&record.token_hash)
        .bind(&record.family_id)
        .bind(&record.subject)
        .bind(roles)
        .bind(scopes)
        .bind(to_i64(record.created_at, "created_at")?)
        .bind(to_i64(record.expires_at, "expires_at")?)
        .bind(consumed_at)
        .bind(record.replaced_by)
        .bind(revoked_at)
        .bind(record.session_id)
        .execute(self.db.pool())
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
        let row = query(
            "SELECT token_hash, family_id, subject, roles, scopes, created_at, \
             expires_at, consumed_at, replaced_by, revoked_at, session_id \
             FROM sefir_refresh_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(self.db.pool())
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
        let result = query(
            "UPDATE sefir_refresh_tokens SET consumed_at = $2, replaced_by = $3 \
             WHERE token_hash = $1 AND consumed_at IS NULL AND revoked_at IS NULL",
        )
        .bind(token_hash)
        .bind(to_i64(consumed_at, "consumed_at")?)
        .bind(replaced_by)
        .execute(self.db.pool())
        .await
        .map_err(store_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn revoke_family(&self, family_id: &str, revoked_at: u64) -> Result<usize, AuthError> {
        let result = query(
            "UPDATE sefir_refresh_tokens SET revoked_at = $2 \
             WHERE family_id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .bind(to_i64(revoked_at, "revoked_at")?)
        .execute(self.db.pool())
        .await
        .map_err(store_error)?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }

    async fn revoke(&self, token_hash: &str, revoked_at: u64) -> Result<bool, AuthError> {
        let result = query(
            "UPDATE sefir_refresh_tokens SET revoked_at = $2 \
             WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(token_hash)
        .bind(to_i64(revoked_at, "revoked_at")?)
        .execute(self.db.pool())
        .await
        .map_err(store_error)?;
        Ok(result.rows_affected() == 1)
    }

    async fn family_session_ids(&self, family_id: &str) -> Result<Vec<String>, AuthError> {
        query_scalar::<_, String>(
            "SELECT DISTINCT session_id FROM sefir_refresh_tokens \
             WHERE family_id = $1 AND session_id IS NOT NULL ORDER BY session_id",
        )
        .bind(family_id)
        .fetch_all(self.db.pool())
        .await
        .map_err(store_error)
    }

    async fn list(&self) -> Result<Vec<RefreshTokenRecord>, AuthError> {
        let rows = query(
            "SELECT token_hash, family_id, subject, roles, scopes, created_at, \
             expires_at, consumed_at, replaced_by, revoked_at, session_id \
             FROM sefir_refresh_tokens ORDER BY created_at ASC, token_hash ASC",
        )
        .fetch_all(self.db.pool())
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
        let result = query(
            "DELETE FROM sefir_api_keys \
             WHERE expires_at IS NOT NULL AND expires_at <= $1",
        )
        .bind(to_i64(now_secs, "now_secs")?)
        .execute(self.db.pool())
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
        let result = query(
            "INSERT INTO sefir_api_keys \
             (id, key_hash, subject, roles, scopes, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&record.id)
        .bind(&record.key_hash)
        .bind(&record.subject)
        .bind(roles)
        .bind(scopes)
        .bind(to_i64(record.created_at, "created_at")?)
        .bind(expires_at)
        .execute(self.db.pool())
        .await
        .map_err(store_error)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::Store("API key id already exists".to_owned()));
        }
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<ApiKeyRecord>, AuthError> {
        let row = query(
            "SELECT id, key_hash, subject, roles, scopes, created_at, expires_at \
             FROM sefir_api_keys WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(self.db.pool())
        .await
        .map_err(store_error)?;
        row.as_ref().map(parse_api_key).transpose()
    }

    async fn delete(&self, id: &str) -> Result<bool, AuthError> {
        let result = query("DELETE FROM sefir_api_keys WHERE id = $1")
            .bind(id)
            .execute(self.db.pool())
            .await
            .map_err(store_error)?;
        Ok(result.rows_affected() > 0)
    }

    async fn list(&self) -> Result<Vec<ApiKeyRecord>, AuthError> {
        let rows = query(
            "SELECT id, key_hash, subject, roles, scopes, created_at, expires_at \
             FROM sefir_api_keys ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(self.db.pool())
        .await
        .map_err(store_error)?;
        rows.iter().map(parse_api_key).collect()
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
            query(&format!("DELETE FROM {table}"))
                .execute(db.pool())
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
            query(&format!("DELETE FROM {table}"))
                .execute(db.pool())
                .await
                .expect("clean table");
        }
    }
}
