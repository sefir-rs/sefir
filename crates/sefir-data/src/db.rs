//! SeaORM connection wrapper, raw SQL migration runner, and health check.

use std::fmt;
use std::ops::Deref;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use sea_orm::{
    ConnectOptions, ConnectionTrait, Database as SeaDatabase, DatabaseBackend, DatabaseConnection,
    DatabaseTransaction, Statement, TransactionTrait, Value,
};
use sha2::{Digest, Sha256};

use crate::error::{DataError, DataResult};

const MIGRATIONS_TABLE: &str = "_sefir_schema_migrations";

/// A cloneable database handle backed by a SeaORM [`DatabaseConnection`]
/// (PostgreSQL via SeaORM's `sqlx-postgres` driver).
///
/// Register the database on the application state with `App::state(db)` (or
/// `App::database(db)` through the facade's `data` feature) so handlers can use
/// the [`crate::Tx`] extractor and `State<Database>`. SeaORM entities/queries
/// accept the connection via [`Database::connection`] (or `Deref`):
///
/// ```no_run
/// # use sefir_data::Database;
/// # async fn demo(db: Database) -> Result<(), Box<dyn std::error::Error>> {
/// let connection = db.connection(); // &sea_orm::DatabaseConnection
/// // let users = users::Entity::find().all(connection).await?;
/// # let _ = connection;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Database {
    connection: DatabaseConnection,
}

impl fmt::Debug for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Database").finish_non_exhaustive()
    }
}

impl Deref for Database {
    type Target = DatabaseConnection;

    fn deref(&self) -> &Self::Target {
        &self.connection
    }
}

impl AsRef<DatabaseConnection> for Database {
    fn as_ref(&self) -> &DatabaseConnection {
        &self.connection
    }
}

impl Database {
    /// Connects to `url` with a pool of up to 10 connections.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::SeaOrm`] when the URL is invalid or the database is
    /// unreachable.
    pub async fn connect(url: &str) -> DataResult<Self> {
        Self::connect_with_size(url, 10).await
    }

    /// Connects to `url` using a pool with the given maximum connection count.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Config`] for a zero pool size and
    /// [`DataError::SeaOrm`] when the URL is invalid or the database is
    /// unreachable.
    pub async fn connect_with_size(url: &str, max_connections: u32) -> DataResult<Self> {
        if max_connections == 0 {
            return Err(DataError::Config(
                "max_connections must be greater than zero".to_owned(),
            ));
        }
        let mut options = ConnectOptions::new(url.to_owned());
        options.max_connections(max_connections);
        let connection = SeaDatabase::connect(options).await?;
        Ok(Self { connection })
    }

    /// Wraps an existing SeaORM connection.
    #[must_use]
    pub fn from_connection(connection: DatabaseConnection) -> Self {
        Self { connection }
    }

    /// Returns the underlying SeaORM connection for entities/queries.
    #[must_use]
    pub fn connection(&self) -> &DatabaseConnection {
        &self.connection
    }

    /// Checks that the database accepts a trivial ping.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::SeaOrm`] when the ping fails.
    pub async fn ping(&self) -> DataResult<()> {
        self.connection.ping().await?;
        Ok(())
    }

    /// Applies `*.sql` migrations from `dir` in filename order.
    ///
    /// Tracks applied files in `_sefir_schema_migrations(version, checksum,
    /// applied_at)`; an already-applied filename whose SHA-256 checksum changed
    /// is rejected (fail closed). Each file runs inside a SeaORM transaction
    /// with a multi-statement unprepared SQL execution (PostgreSQL). Files are
    /// read in filename order and executed once.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Migration`] when the directory cannot be read, a
    /// migration changed after apply, or a SQL file fails; database errors are
    /// returned as [`DataError::SeaOrm`].
    pub async fn migrate(&self, dir: impl AsRef<Path>) -> DataResult<()> {
        self.connection
            .execute_unprepared(&format!(
                "CREATE TABLE IF NOT EXISTS {MIGRATIONS_TABLE} (
                    version TEXT PRIMARY KEY,
                    checksum TEXT NOT NULL,
                    applied_at BIGINT NOT NULL
                )"
            ))
            .await?;

        let mut files = Vec::new();
        let entries = std::fs::read_dir(dir.as_ref()).map_err(|error| {
            DataError::Migration(format!("could not read migrations directory: {error}"))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                DataError::Migration(format!("could not read migrations directory: {error}"))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if path.extension().is_some_and(|ext| ext == "sql") {
                files.push((name.to_owned(), path));
            }
        }
        files.sort_by(|left, right| left.0.cmp(&right.0));

        for (name, path) in files {
            let sql = std::fs::read_to_string(&path).map_err(|error| {
                DataError::Migration(format!("could not read migration `{name}`: {error}"))
            })?;
            let checksum = sha256_hex(sql.as_bytes());

            let existing = self
                .connection
                .query_one(Statement::from_sql_and_values(
                    DatabaseBackend::Postgres,
                    format!("SELECT checksum FROM {MIGRATIONS_TABLE} WHERE version = $1"),
                    [Value::String(Some(Box::new(name.clone())))],
                ))
                .await?;
            if let Some(row) = existing {
                let applied_checksum: String = row.try_get("", "checksum")?;
                if applied_checksum != checksum {
                    return Err(DataError::Migration(format!(
                        "migration `{name}` changed after it was applied"
                    )));
                }
                continue;
            }

            let tx = self.connection.begin().await?;
            if let Err(error) = tx.execute_unprepared(&sql).await {
                let _ = tx.rollback().await;
                return Err(error.into());
            }
            let applied_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let insert = Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                format!(
                    "INSERT INTO {MIGRATIONS_TABLE} (version, checksum, applied_at) \
                     VALUES ($1, $2, $3)"
                ),
                [
                    Value::String(Some(Box::new(name.clone()))),
                    Value::String(Some(Box::new(checksum))),
                    Value::BigInt(Some(i64::try_from(applied_at).unwrap_or(i64::MAX))),
                ],
            );
            if let Err(error) = tx.execute(insert).await {
                let _ = tx.rollback().await;
                return Err(error.into());
            }
            tx.commit().await?;
        }
        Ok(())
    }

    /// Begins a SeaORM transaction directly on the connection.
    ///
    /// Most handlers should use the [`crate::Tx`] extractor instead.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::SeaOrm`] when the transaction cannot begin.
    pub async fn begin(&self) -> DataResult<DatabaseTransaction> {
        Ok(self.connection.begin().await?)
    }

    /// Closes the connection pool, waiting for checked-out connections.
    pub async fn close(&self) {
        let _ = self.connection.clone().close().await;
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}
