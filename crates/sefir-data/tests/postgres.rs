//! PostgreSQL integration tests for SeaORM connections, migrations, and transactions.
//!
//! Runs when `DATABASE_URL` is set (CI provides a PostgreSQL service); skips
//! cleanly otherwise.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::time::Duration;

use axum::extract::FromRequestParts;
use sefir_core::SefirState;
use sefir_data::sea_orm::{ConnectionTrait, DatabaseBackend, EntityTrait, Set, Statement, Value};
use sefir_data::{Database, DatabaseConfig, Tx};

#[allow(unreachable_pub)]
mod test_item {
    use sefir_data::sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "sefir_data_test_items")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: i64,
        pub name: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

const TABLE: &str = "sefir_data_test_items";
const MIGRATION_VERSION: &str = "20260101000001_create_items.sql";

fn database_url() -> Option<String> {
    std::env::var("DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn temp_migrations() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sefir-data-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp migrations dir");
    std::fs::write(
        dir.join(MIGRATION_VERSION),
        format!("CREATE TABLE {TABLE} (id BIGINT PRIMARY KEY, name TEXT NOT NULL);"),
    )
    .expect("write migration");
    dir
}

fn sql(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

async fn reset_test_table(db: &Database, delete_migration: bool) {
    db.connection()
        .execute_unprepared(&format!("DROP TABLE IF EXISTS {TABLE}"))
        .await
        .expect("drop test table");
    if delete_migration {
        let exists = db
            .connection()
            .query_one(sql(
                "SELECT to_regclass('_sefir_schema_migrations') IS NOT NULL AS exists",
                Vec::new(),
            ))
            .await
            .expect("check migrations table")
            .expect("row");
        let exists: bool = exists.try_get("", "exists").expect("exists");
        if exists {
            db.connection()
                .execute(sql(
                    "DELETE FROM _sefir_schema_migrations WHERE version = $1",
                    vec![Value::from(MIGRATION_VERSION)],
                ))
                .await
                .expect("delete test migration record");
        }
    }
}

#[test]
fn database_config_rejects_invalid_pool_settings() {
    let mut config = DatabaseConfig::default();
    assert!(config.validate().is_ok());
    config.max_connections = 0;
    assert!(config.validate().is_err());
    let config = DatabaseConfig {
        min_connections: DatabaseConfig::default().max_connections + 1,
        ..DatabaseConfig::default()
    };
    assert!(config.validate().is_err());
    let config = DatabaseConfig {
        acquire_timeout: Duration::ZERO,
        ..DatabaseConfig::default()
    };
    assert!(config.validate().is_err());
}

#[tokio::test]
async fn postgres_pool_migrations_and_transactions() {
    let Some(url) = database_url() else {
        eprintln!("skipping PostgreSQL integration test: DATABASE_URL is not set");
        return;
    };
    let db = Database::connect(&url).await.expect("connect postgres");
    db.ping().await.expect("ping");
    let migrations = temp_migrations();
    reset_test_table(&db, true).await;
    let other = db.clone();
    let (first, second) = tokio::join!(db.migrate(&migrations), other.migrate(&migrations));
    first.expect("concurrent migration one");
    second.expect("concurrent migration two");
    db.migrate(&migrations)
        .await
        .expect("third migrate is a no-op");
    let _ = std::fs::remove_dir_all(migrations);

    let mut state = SefirState::new();
    state.insert(db.clone());
    let mut parts = http::Request::builder()
        .body(())
        .expect("request")
        .into_parts()
        .0;

    let tx = Tx::from_request_parts(&mut parts, &state)
        .await
        .expect("begin tx");
    tx.execute(sql(
        &format!("INSERT INTO {TABLE} (id, name) VALUES (1, $1)"),
        vec![Value::from("first")],
    ))
    .await
    .expect("insert in tx");
    tx.execute(sql(
        &format!("INSERT INTO {TABLE} (id, name) VALUES (2, $1)"),
        vec![Value::from("committed")],
    ))
    .await
    .expect("insert in tx");
    tx.commit().await.expect("commit");

    let tx = Tx::from_request_parts(&mut parts, &state)
        .await
        .expect("begin tx");
    tx.execute(sql(
        &format!("INSERT INTO {TABLE} (id, name) VALUES (3, $1)"),
        vec![Value::from("rolled-back")],
    ))
    .await
    .expect("insert in tx");
    drop(tx);

    let row = db
        .connection()
        .query_one(sql(
            &format!("SELECT name FROM {TABLE} WHERE id = 1"),
            Vec::new(),
        ))
        .await
        .expect("select")
        .expect("row");
    let name: String = row.try_get("", "name").expect("name");
    assert_eq!(name, "first");

    let committed = db
        .connection()
        .query_one(sql(
            &format!("SELECT COUNT(*) AS count FROM {TABLE} WHERE id IN (1, 2)"),
            Vec::new(),
        ))
        .await
        .expect("count committed")
        .expect("row");
    let committed: i64 = committed.try_get("", "count").expect("count");
    assert_eq!(committed, 2);
    let rolled_back = db
        .connection()
        .query_one(sql(
            &format!("SELECT COUNT(*) AS count FROM {TABLE} WHERE id = 3"),
            Vec::new(),
        ))
        .await
        .expect("count rolled back")
        .expect("row");
    let rolled_back: i64 = rolled_back.try_get("", "count").expect("count");
    assert_eq!(rolled_back, 0);

    test_item::Entity::insert(test_item::ActiveModel {
        id: Set(10),
        name: Set("entity".to_owned()),
    })
    .exec(db.connection())
    .await
    .expect("entity insert");
    let entity = test_item::Entity::find_by_id(10)
        .one(db.connection())
        .await
        .expect("entity query")
        .expect("entity row");
    assert_eq!(entity.name, "entity");
    reset_test_table(&db, true).await;
    db.close().await;
}
