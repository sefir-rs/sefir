//! SeaORM connection wrapper, raw SQL migration runner, and health check.

use std::fmt;
use std::ops::Deref;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sea_orm::{
    ConnectOptions, ConnectionTrait, Database as SeaDatabase, DatabaseBackend, DatabaseConnection,
    DatabaseTransaction, Statement, TransactionTrait, Value,
};
use sha2::{Digest, Sha256};

use crate::error::{DataError, DataResult};

const MIGRATIONS_TABLE: &str = "_sefir_schema_migrations";
const MIGRATION_LOCK_KEY: i64 = 0x5345_4649_524D_4947;
const DEFAULT_MAX_CONNECTIONS: u32 = 10;

/// PostgreSQL connection-pool and logging configuration for [`Database`].
///
/// The defaults bound connection acquisition, idle/lifetime churn, and disable
/// per-statement SQL tracing; enable `sqlx_logging` only for debugging.
#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    /// Maximum number of connections in the pool (must be positive).
    pub max_connections: u32,
    /// Minimum number of connections kept alive (must not exceed the maximum).
    pub min_connections: u32,
    /// Timeout for establishing a new connection.
    pub connect_timeout: Duration,
    /// Maximum time an idle connection may remain in the pool.
    pub idle_timeout: Duration,
    /// Maximum time a request waits to acquire a connection.
    pub acquire_timeout: Duration,
    /// Maximum lifetime of an individual connection.
    pub max_lifetime: Duration,
    /// Enable SQLx statement logging (off by default to avoid noisy logs).
    pub sqlx_logging: bool,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            min_connections: 0,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(10 * 60),
            acquire_timeout: Duration::from_secs(30),
            max_lifetime: Duration::from_secs(30 * 60),
            sqlx_logging: false,
        }
    }
}

impl DatabaseConfig {
    /// Validates pool settings.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Config`] when the maximum is zero, the minimum
    /// exceeds the maximum, or any timeout is zero.
    pub fn validate(&self) -> DataResult<()> {
        if self.max_connections == 0 {
            return Err(DataError::Config(
                "max_connections must be greater than zero".to_owned(),
            ));
        }
        if self.min_connections > self.max_connections {
            return Err(DataError::Config(
                "min_connections must not exceed max_connections".to_owned(),
            ));
        }
        for (name, value) in [
            ("connect_timeout", self.connect_timeout),
            ("idle_timeout", self.idle_timeout),
            ("acquire_timeout", self.acquire_timeout),
            ("max_lifetime", self.max_lifetime),
        ] {
            if value.is_zero() {
                return Err(DataError::Config(format!(
                    "database {name} must be positive"
                )));
            }
        }
        Ok(())
    }
}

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
    /// Connects to `url` with the default [`DatabaseConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`DataError::SeaOrm`] when the URL is invalid or the database is
    /// unreachable.
    pub async fn connect(url: &str) -> DataResult<Self> {
        Self::connect_with_config(url, DatabaseConfig::default()).await
    }

    /// Connects to `url` using an explicit pool/logging configuration.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Config`] for invalid pool settings and
    /// [`DataError::SeaOrm`] when the URL is invalid or the database is
    /// unreachable.
    pub async fn connect_with_config(url: &str, config: DatabaseConfig) -> DataResult<Self> {
        config.validate()?;
        let mut options = ConnectOptions::new(url.to_owned());
        options
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .connect_timeout(config.connect_timeout)
            .idle_timeout(config.idle_timeout)
            .acquire_timeout(config.acquire_timeout)
            .max_lifetime(config.max_lifetime)
            .sqlx_logging(config.sqlx_logging);
        let connection = SeaDatabase::connect(options).await?;
        Ok(Self { connection })
    }

    /// Connects to `url` using a pool with the given maximum connection count.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Config`] for a zero pool size and
    /// [`DataError::SeaOrm`] when the URL is invalid or the database is
    /// unreachable.
    pub async fn connect_with_size(url: &str, max_connections: u32) -> DataResult<Self> {
        Self::connect_with_config(
            url,
            DatabaseConfig {
                max_connections,
                ..DatabaseConfig::default()
            },
        )
        .await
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

    /// Applies `*.sql` migrations from `dir` in filename order under a
    /// PostgreSQL advisory lock.
    ///
    /// Tracks applied files in `_sefir_schema_migrations(version, checksum,
    /// applied_at)`; an already-applied filename whose SHA-256 checksum changed
    /// is rejected (fail closed). The lock prevents concurrent instances from
    /// applying migrations simultaneously; all pending files and checksum
    /// inserts run in one SeaORM transaction and roll back together on failure.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Migration`] when the directory cannot be read, a
    /// migration changed after apply; database errors are returned as
    /// [`DataError::SeaOrm`].
    pub async fn migrate(&self, dir: impl AsRef<Path>) -> DataResult<()> {
        let tx = self.connection.begin().await?;
        let lock = Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "SELECT pg_advisory_xact_lock($1)",
            [Value::BigInt(Some(MIGRATION_LOCK_KEY))],
        );
        if let Err(error) = tx.query_one(lock).await {
            let _ = tx.rollback().await;
            return Err(error.into());
        }
        if let Err(error) = Self::migrate_in_transaction(&tx, dir.as_ref()).await {
            let _ = tx.rollback().await;
            return Err(error);
        }
        tx.commit().await?;
        Ok(())
    }

    async fn migrate_in_transaction(tx: &DatabaseTransaction, dir: &Path) -> DataResult<()> {
        tx.execute_unprepared(&format!(
            "CREATE TABLE IF NOT EXISTS {MIGRATIONS_TABLE} (
                version TEXT PRIMARY KEY,
                checksum TEXT NOT NULL,
                applied_at BIGINT NOT NULL
            )"
        ))
        .await?;

        let mut files = Vec::new();
        let entries = std::fs::read_dir(dir).map_err(|error| {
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

            let existing = tx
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

            tx.execute_unprepared(&sql).await?;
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
                    Value::String(Some(Box::new(name))),
                    Value::String(Some(Box::new(checksum))),
                    Value::BigInt(Some(i64::try_from(applied_at).unwrap_or(i64::MAX))),
                ],
            );
            tx.execute(insert).await?;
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
