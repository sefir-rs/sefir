//! PostgreSQL integration tests for pools, migrations, and transactions.
//!
//! Runs when `DATABASE_URL` is set (CI provides a PostgreSQL service); skips
//! cleanly otherwise.

use axum::extract::FromRequestParts;
use sefir_core::SefirState;
use sefir_data::{Database, Tx};
use sqlx::query::query;
use sqlx::query_scalar::query_scalar;
use sqlx::row::Row;

fn database_url() -> Option<String> {
    std::env::var("DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn temp_migrations() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sefir-data-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp migrations dir");
    std::fs::write(
        dir.join("20260101000001_create_items.sql"),
        "CREATE TABLE items (id BIGINT PRIMARY KEY, name TEXT NOT NULL);",
    )
    .expect("write migration");
    dir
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
    db.migrate(&migrations).await.expect("run migrations");
    db.migrate(&migrations)
        .await
        .expect("second migrate is a no-op");
    let _ = std::fs::remove_dir_all(migrations);

    query("DELETE FROM items WHERE id IN (1, 2)")
        .execute(db.pool())
        .await
        .expect("clean test rows");
    query("INSERT INTO items (id, name) VALUES (1, 'first')")
        .execute(db.pool())
        .await
        .expect("insert");
    let row = query("SELECT name FROM items WHERE id = 1")
        .fetch_one(db.pool())
        .await
        .expect("select");
    let name: String = row.get("name");
    assert_eq!(name, "first");

    let mut state = SefirState::new();
    state.insert(db.clone());
    let mut parts = http::Request::builder()
        .body(())
        .expect("request")
        .into_parts()
        .0;

    let mut tx = Tx::from_request_parts(&mut parts, &state)
        .await
        .expect("begin tx");
    query("INSERT INTO items (id, name) VALUES (2, 'committed')")
        .execute(&mut *tx)
        .await
        .expect("insert in tx");
    tx.commit().await.expect("commit");

    let mut tx = Tx::from_request_parts(&mut parts, &state)
        .await
        .expect("begin tx");
    query("INSERT INTO items (id, name) VALUES (3, 'rolled-back')")
        .execute(&mut *tx)
        .await
        .expect("insert in tx");
    drop(tx);

    let committed: i64 = query_scalar("SELECT COUNT(*) FROM items WHERE id = 2")
        .fetch_one(db.pool())
        .await
        .expect("count committed");
    assert_eq!(committed, 1);
    let rolled_back: i64 = query_scalar("SELECT COUNT(*) FROM items WHERE id = 3")
        .fetch_one(db.pool())
        .await
        .expect("count rolled back");
    assert_eq!(rolled_back, 0);
    db.close().await;
}
