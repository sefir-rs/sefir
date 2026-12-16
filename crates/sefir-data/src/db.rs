//! SQLx pool wrapper and migration runner.

use std::path::Path;
use std::sync::Once;

use sqlx::any::{Any, AnyPoolOptions};
use sqlx::pool::Pool;

use crate::error::{DataError, DataResult};

static INSTALL_DRIVERS: Once = Once::new();

fn install_default_drivers() {
    INSTALL_DRIVERS.call_once(|| {
        #[cfg(feature = "postgres")]
        {
            sqlx::any::driver::install_drivers(&[sqlx_postgres::any::DRIVER])
                .expect("failed to install the PostgreSQL Any driver");
        }
        #[cfg(not(feature = "postgres"))]
        {
            panic!("sefir-data requires the `postgres` driver feature");
        }
    });
}

/// A cloneable database handle backed by a SQLx `AnyPool`.
///
/// `Database::connect` accepts PostgreSQL (`postgres://`) URLs. MySQL and
/// SQLite driver features are deferred until a patched SQLx/libsqlite3-sys
/// set is compatible with the workspace MSRV.
///
/// Register the database on the application state with `App::state(db)` (or
/// `App::database(db)` through the facade's `data` feature) so handlers can use
/// the [`crate::Tx`] extractor and `State<Database>`.
#[derive(Clone, Debug)]
pub struct Database {
    pool: Pool<Any>,
}

impl Database {
    /// Connects to `url` using a pool with the given maximum connection count.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Config`] for a zero pool size and
    /// [`DataError::Sqlx`] when the URL is invalid or the database is
    /// unreachable.
    pub async fn connect_with_size(url: &str, max_connections: u32) -> DataResult<Self> {
        if max_connections == 0 {
            return Err(DataError::Config(
                "max_connections must be greater than zero".to_owned(),
            ));
        }
        install_default_drivers();
        let pool = AnyPoolOptions::new()
            .max_connections(max_connections)
            .connect(url)
            .await?;
        Ok(Self { pool })
    }

    /// Connects to `url` with a default pool size of 10 connections.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Sqlx`] when the URL is invalid or the database is
    /// unreachable.
    pub async fn connect(url: &str) -> DataResult<Self> {
        Self::connect_with_size(url, 10).await
    }

    /// Wraps an existing `AnyPool`.
    #[must_use]
    pub fn from_pool(pool: Pool<Any>) -> Self {
        install_default_drivers();
        Self { pool }
    }

    /// Returns the underlying SQLx pool.
    #[must_use]
    pub fn pool(&self) -> &Pool<Any> {
        &self.pool
    }

    /// Checks that the database accepts a trivial `SELECT 1`.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Sqlx`] when the query fails.
    pub async fn ping(&self) -> DataResult<()> {
        sqlx::query::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Runs SQL migrations from `dir`.
    ///
    /// Files must follow SQLx's migration naming convention
    /// (`<version>_<description>.sql`). Applied migrations are recorded in
    /// `_sqlx_migrations` by SQLx.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Migrate`] when the directory cannot be read or a
    /// migration fails.
    pub async fn migrate(&self, dir: impl AsRef<Path>) -> DataResult<()> {
        let migrator = sqlx::migrate::Migrator::new(dir.as_ref()).await?;
        migrator.run(&self.pool).await?;
        Ok(())
    }

    /// Begins a transaction directly on the pool.
    ///
    /// Most handlers should use the [`crate::Tx`] extractor instead.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Sqlx`] when the pool cannot provide a connection.
    pub async fn begin(&self) -> DataResult<sqlx::transaction::Transaction<'static, Any>> {
        Ok(self.pool.begin().await?)
    }

    /// Closes the pool, waiting for checked-out connections to be returned.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}
