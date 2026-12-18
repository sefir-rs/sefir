//! SeaORM/PostgreSQL-backed shared [`IdempotencyStore`].
//!
//! Rows in `sefir_idempotency_keys` hold a fingerprint, an in-flight/completed
//! state, the encoded response (completed rows only), the reservation TTL, and
//! Unix-second expiry. `begin` uses a conditional `INSERT ... ON CONFLICT DO
//! UPDATE ... WHERE expires_at <= now` so concurrent instances race safely on
//! one row; `complete` is a guarded update that only transitions an unexpired
//! in-flight row, and `release` only deletes an in-flight row. Expired rows are
//! ignored immediately and can be removed by [`PostgresIdempotencyStore::purge_expired`].

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::db::Database;
use crate::error::{DataError, DataResult};
use crate::idempotency::{
    IdempotencyBegin, IdempotencyStore, StoredResponse, decode_stored_response,
    encode_stored_response,
};
use async_trait::async_trait;
use sea_orm::{ConnectionTrait, DatabaseBackend, QueryResult, Statement, Value};

/// Embedded PostgreSQL schema for the idempotency store.
pub const IDEMPOTENCY_SCHEMA_SQL: &str =
    include_str!("../migrations-postgres/0002_idempotency.sql");

const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const STATE_IN_FLIGHT: i16 = 0;
const STATE_COMPLETE: i16 = 1;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn to_i64(value: u64, field: &str) -> DataResult<i64> {
    i64::try_from(value)
        .map_err(|_| DataError::Store(format!("idempotency field `{field}` exceeds BIGINT")))
}

fn statement(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

/// Creates the idempotency table/index if they do not exist.
///
/// Idempotent (`CREATE ... IF NOT EXISTS`); for versioned deployment use
/// `migrations-postgres/0002_idempotency.sql` with [`Database::migrate`].
///
/// # Errors
///
/// Returns [`DataError::Store`] when a statement fails.
pub async fn ensure_idempotency_schema(db: &Database) -> DataResult<()> {
    let cleaned = IDEMPOTENCY_SCHEMA_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for statement in cleaned.split(';') {
        let statement = statement.trim();
        if statement.is_empty() {
            continue;
        }
        db.connection()
            .execute_unprepared(statement)
            .await
            .map_err(|error| {
                DataError::Store(format!("idempotency schema migration failed: {error}"))
            })?;
    }
    Ok(())
}

fn response_bytes(response: &StoredResponse) -> usize {
    response
        .body
        .len()
        .saturating_add(
            response
                .headers
                .iter()
                .map(|(name, value)| name.len().saturating_add(value.len()))
                .sum::<usize>(),
        )
        .saturating_add(64)
}

/// PostgreSQL-backed shared idempotency store.
#[derive(Clone)]
pub struct PostgresIdempotencyStore {
    db: Database,
    max_response_bytes: usize,
}

impl fmt::Debug for PostgresIdempotencyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresIdempotencyStore")
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl PostgresIdempotencyStore {
    /// Creates a store over `db` (call [`ensure_idempotency_schema`] or apply
    /// the SQL migration first).
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self {
            db,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Returns the underlying database handle.
    #[must_use]
    pub fn database(&self) -> &Database {
        &self.db
    }

    /// Sets the maximum in-memory response size accepted by [`Self::complete`].
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Deletes rows whose expiry is at or before the current Unix time.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::SeaOrm`] if the query fails.
    pub async fn purge_expired(&self) -> DataResult<usize> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes rows expired at or before `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::SeaOrm`] if the query fails.
    pub async fn purge_expired_at(&self, now_secs: u64) -> DataResult<usize> {
        let result = self
            .db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_idempotency_keys WHERE expires_at <= $1",
                vec![Value::from(to_i64(now_secs, "now_secs")?)],
            ))
            .await?;
        Ok(usize::try_from(result.rows_affected()).unwrap_or(0))
    }

    async fn select_existing(&self, key: &str, now: i64) -> DataResult<Option<QueryResult>> {
        self.db
            .connection()
            .query_one(statement(
                "SELECT fingerprint, state, response FROM sefir_idempotency_keys \
                 WHERE scope_key = $1 AND expires_at > $2",
                vec![Value::from(key), Value::from(now)],
            ))
            .await
            .map_err(DataError::from)
    }

    fn parse_existing(
        &self,
        row: &QueryResult,
        fingerprint: &str,
    ) -> DataResult<Option<IdempotencyBegin>> {
        let stored_fingerprint: String = row.try_get("", "fingerprint").map_err(|error| {
            DataError::Store(format!("idempotency fingerprint read failed: {error}"))
        })?;
        if stored_fingerprint != fingerprint {
            return Ok(Some(IdempotencyBegin::Conflict));
        }
        let state: i16 = row
            .try_get("", "state")
            .map_err(|error| DataError::Store(format!("idempotency state read failed: {error}")))?;
        match state {
            STATE_IN_FLIGHT => Ok(Some(IdempotencyBegin::Conflict)),
            STATE_COMPLETE => {
                let response: Option<String> = row.try_get("", "response").map_err(|error| {
                    DataError::Store(format!("idempotency response read failed: {error}"))
                })?;
                let Some(response) = response else {
                    return Err(DataError::Store(
                        "completed idempotency row is missing its response".to_owned(),
                    ));
                };
                Ok(Some(IdempotencyBegin::Replay(decode_stored_response(
                    &response,
                )?)))
            }
            _ => Err(DataError::Store(
                "idempotency row has an invalid state".to_owned(),
            )),
        }
    }
}

#[async_trait]
impl IdempotencyStore for PostgresIdempotencyStore {
    async fn begin(
        &self,
        key: &str,
        fingerprint: &str,
        ttl: Duration,
    ) -> DataResult<IdempotencyBegin> {
        let now = to_i64(now_secs(), "now_secs")?;
        let ttl_secs = to_i64(ttl.as_secs().max(1), "ttl_secs")?;
        let expires_at = now
            .checked_add(ttl_secs)
            .ok_or_else(|| DataError::Store("idempotency expiry overflows BIGINT".to_owned()))?;
        for _ in 0..3 {
            let inserted = self
                .db
                .connection()
                .query_one(statement(
                    "INSERT INTO sefir_idempotency_keys \
                     (scope_key, fingerprint, state, response, ttl_secs, expires_at, created_at) \
                     VALUES ($1, $2, $3, NULL, $4, $5, $6) \
                     ON CONFLICT (scope_key) DO UPDATE SET \
                       fingerprint = EXCLUDED.fingerprint, \
                       state = EXCLUDED.state, \
                       response = NULL, \
                       ttl_secs = EXCLUDED.ttl_secs, \
                       expires_at = EXCLUDED.expires_at, \
                       created_at = EXCLUDED.created_at \
                     WHERE sefir_idempotency_keys.expires_at <= $6 \
                     RETURNING scope_key",
                    vec![
                        Value::from(key),
                        Value::from(fingerprint),
                        Value::from(i32::from(STATE_IN_FLIGHT)),
                        Value::from(ttl_secs),
                        Value::from(expires_at),
                        Value::from(now),
                    ],
                ))
                .await?;
            if inserted.is_some() {
                return Ok(IdempotencyBegin::New);
            }
            let Some(row) = self.select_existing(key, now).await? else {
                // The row was removed between statements; retry the atomic
                // reservation attempt.
                continue;
            };
            return self
                .parse_existing(&row, fingerprint)
                .map(|begin| begin.unwrap_or(IdempotencyBegin::Conflict));
        }
        Err(DataError::Store(
            "idempotency reservation raced with concurrent cleanup".to_owned(),
        ))
    }

    async fn complete(&self, key: &str, response: StoredResponse) -> DataResult<()> {
        if response_bytes(&response) > self.max_response_bytes {
            return Err(DataError::Store(
                "idempotency response exceeds the configured PostgreSQL store byte limit"
                    .to_owned(),
            ));
        }
        let encoded = encode_stored_response(&response)?;
        let now = to_i64(now_secs(), "now_secs")?;
        self.db
            .connection()
            .execute(statement(
                "UPDATE sefir_idempotency_keys \
                 SET state = $2, response = $3, expires_at = $4 + ttl_secs \
                 WHERE scope_key = $1 AND state = $5 AND expires_at > $4",
                vec![
                    Value::from(key),
                    Value::from(i32::from(STATE_COMPLETE)),
                    Value::from(encoded),
                    Value::from(now),
                    Value::from(i32::from(STATE_IN_FLIGHT)),
                ],
            ))
            .await?;
        Ok(())
    }

    async fn release(&self, key: &str) -> DataResult<()> {
        self.db
            .connection()
            .execute(statement(
                "DELETE FROM sefir_idempotency_keys WHERE scope_key = $1 AND state = $2",
                vec![Value::from(key), Value::from(i32::from(STATE_IN_FLIGHT))],
            ))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires DATABASE_URL pointing at a disposable PostgreSQL database"]
    async fn postgres_idempotency_store_is_atomic_and_expires() {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for this test");
        let db = Database::connect(&url).await.expect("connect");
        ensure_idempotency_schema(&db).await.expect("schema");
        let store = PostgresIdempotencyStore::new(db.clone());
        let other = PostgresIdempotencyStore::new(db.clone());
        let key = format!("scope-{}", uuid::Uuid::new_v4());

        assert!(matches!(
            store
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("begin"),
            IdempotencyBegin::New
        ));
        assert!(matches!(
            other
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("in-flight race"),
            IdempotencyBegin::Conflict
        ));
        assert!(matches!(
            other
                .begin(&key, "fp-2", Duration::from_secs(30))
                .await
                .expect("fingerprint conflict"),
            IdempotencyBegin::Conflict
        ));
        store.release(&key).await.expect("release");
        assert!(matches!(
            other
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("retry after release"),
            IdempotencyBegin::New
        ));
        let response = StoredResponse {
            status: 201,
            headers: vec![("content-type".to_owned(), b"application/json".to_vec())],
            body: br#"{"id":"abc"}"#.to_vec(),
        };
        store
            .complete(&key, response.clone())
            .await
            .expect("complete");
        match other
            .begin(&key, "fp-1", Duration::from_secs(30))
            .await
            .expect("replay")
        {
            IdempotencyBegin::Replay(stored) => {
                assert_eq!(stored.status, 201);
                assert_eq!(stored.headers, response.headers);
                assert_eq!(stored.body, response.body);
            }
            other => panic!("expected replay, got {other:?}"),
        }
        assert!(matches!(
            other
                .begin(&key, "fp-2", Duration::from_secs(30))
                .await
                .expect("fingerprint mismatch"),
            IdempotencyBegin::Conflict
        ));
        store.release(&key).await.expect("release complete");
        assert!(matches!(
            store
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("still complete"),
            IdempotencyBegin::Replay(_)
        ));

        let expiring = format!("expire-{}", uuid::Uuid::new_v4());
        assert!(matches!(
            store
                .begin(&expiring, "fp", Duration::from_secs(1))
                .await
                .expect("begin expiring"),
            IdempotencyBegin::New
        ));
        let removed = store
            .purge_expired_at(now_secs() + 10)
            .await
            .expect("purge");
        assert!(removed >= 1);
        assert!(matches!(
            store
                .begin(&expiring, "fp", Duration::from_secs(30))
                .await
                .expect("purged can be reserved"),
            IdempotencyBegin::New
        ));
        store.release(&expiring).await.expect("cleanup");

        let limited = store.clone().with_max_response_bytes(8);
        let oversize = format!("oversize-{}", uuid::Uuid::new_v4());
        limited
            .begin(&oversize, "fp", Duration::from_secs(30))
            .await
            .expect("begin oversize");
        assert!(limited.complete(&oversize, response).await.is_err());
        store.release(&oversize).await.expect("cleanup oversize");
    }
}
