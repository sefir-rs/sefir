//! PostgreSQL schema.
//!
//! [`ensure_schema`] is idempotent and safe to call from several instances at
//! once. Every table is prefixed with `sefir_commerce_`.
//!
//! Money columns hold minor units. `CHECK` constraints keep stock consistent
//! even if application code has a bug: reserved stock can never exceed stock on
//! hand, and neither can go negative.

use sefir::Database;
use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, Statement, Value};

use crate::error::CommerceError;

const SCHEMA_LOCK_KEY: i64 = 0x5EF1_C0DE_0001;

/// The schema as SQL. Statements are separated by `;` and comment lines start
/// with `--` at the beginning of a line.
pub const SCHEMA_SQL: &str = r#"
-- Products and stock.
CREATE TABLE IF NOT EXISTS sefir_commerce_products (
    id UUID PRIMARY KEY,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    price_minor BIGINT NOT NULL CHECK (price_minor >= 0 AND price_minor <= 1000000000000),
    currency TEXT NOT NULL,
    tax_rate_bps INTEGER NOT NULL CHECK (tax_rate_bps >= 0 AND tax_rate_bps <= 10000),
    stock_on_hand INTEGER NOT NULL DEFAULT 0 CHECK (stock_on_hand >= 0),
    stock_reserved INTEGER NOT NULL DEFAULT 0 CHECK (stock_reserved >= 0),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (stock_reserved <= stock_on_hand)
);
CREATE INDEX IF NOT EXISTS sefir_commerce_products_listing_idx
    ON sefir_commerce_products (created_at DESC, id DESC);
-- Carts: one row per owner and product.
CREATE TABLE IF NOT EXISTS sefir_commerce_cart_items (
    owner_id TEXT NOT NULL,
    product_id UUID NOT NULL REFERENCES sefir_commerce_products (id) ON DELETE CASCADE,
    quantity INTEGER NOT NULL CHECK (quantity >= 1 AND quantity <= 1000),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (owner_id, product_id)
);
-- Orders keep a snapshot of prices, so later catalog changes never alter them.
CREATE SEQUENCE IF NOT EXISTS sefir_commerce_order_seq;
CREATE TABLE IF NOT EXISTS sefir_commerce_orders (
    id UUID PRIMARY KEY,
    number TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_payment', 'paid', 'shipped', 'delivered', 'cancelled')),
    currency TEXT NOT NULL,
    tax_inclusive BOOLEAN NOT NULL,
    net_minor BIGINT NOT NULL CHECK (net_minor >= 0),
    tax_minor BIGINT NOT NULL CHECK (tax_minor >= 0),
    gross_minor BIGINT NOT NULL CHECK (gross_minor >= 0),
    email TEXT NOT NULL,
    shipping JSONB NOT NULL,
    reservation_expires_at TIMESTAMPTZ,
    needs_refund BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    paid_at TIMESTAMPTZ,
    shipped_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    cancelled_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS sefir_commerce_orders_owner_idx
    ON sefir_commerce_orders (owner_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS sefir_commerce_orders_listing_idx
    ON sefir_commerce_orders (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS sefir_commerce_orders_expiry_idx
    ON sefir_commerce_orders (reservation_expires_at) WHERE status = 'pending_payment';
CREATE TABLE IF NOT EXISTS sefir_commerce_order_lines (
    order_id UUID NOT NULL REFERENCES sefir_commerce_orders (id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    product_id UUID NOT NULL REFERENCES sefir_commerce_products (id) ON DELETE RESTRICT,
    sku TEXT NOT NULL,
    name TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity >= 1 AND quantity <= 1000),
    unit_price_minor BIGINT NOT NULL CHECK (unit_price_minor >= 0),
    tax_rate_bps INTEGER NOT NULL CHECK (tax_rate_bps >= 0 AND tax_rate_bps <= 10000),
    net_minor BIGINT NOT NULL CHECK (net_minor >= 0),
    tax_minor BIGINT NOT NULL CHECK (tax_minor >= 0),
    gross_minor BIGINT NOT NULL CHECK (gross_minor >= 0),
    PRIMARY KEY (order_id, position)
);
-- Payments and processed webhook events.
CREATE TABLE IF NOT EXISTS sefir_commerce_payments (
    id UUID PRIMARY KEY,
    order_id UUID NOT NULL REFERENCES sefir_commerce_orders (id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_ref TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'succeeded', 'failed', 'cancelled', 'refund_required')),
    amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
    currency TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, provider_ref)
);
CREATE INDEX IF NOT EXISTS sefir_commerce_payments_order_idx
    ON sefir_commerce_payments (order_id, created_at DESC);
CREATE TABLE IF NOT EXISTS sefir_commerce_webhook_events (
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, event_id)
);
CREATE INDEX IF NOT EXISTS sefir_commerce_webhook_events_received_idx
    ON sefir_commerce_webhook_events (received_at)
"#;

/// Objects whose presence means the schema is complete.
const REQUIRED_OBJECTS: &[&str] = &[
    "sefir_commerce_products",
    "sefir_commerce_products_listing_idx",
    "sefir_commerce_cart_items",
    "sefir_commerce_order_seq",
    "sefir_commerce_orders",
    "sefir_commerce_orders_owner_idx",
    "sefir_commerce_orders_listing_idx",
    "sefir_commerce_orders_expiry_idx",
    "sefir_commerce_order_lines",
    "sefir_commerce_payments",
    "sefir_commerce_payments_order_idx",
    "sefir_commerce_webhook_events",
    "sefir_commerce_webhook_events_received_idx",
];

async fn schema_complete<C: ConnectionTrait>(conn: &C) -> Result<bool, CommerceError> {
    let names = REQUIRED_OBJECTS
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ");
    // `to_regclass` takes no lock on the object, so this check never waits for
    // (or deadlocks with) running traffic.
    let row = conn
        .query_one(Statement::from_string(
            DatabaseBackend::Postgres,
            format!(
                "SELECT COUNT(*)::bigint AS present FROM unnest(ARRAY[{names}]) AS n \
                 WHERE to_regclass(n) IS NOT NULL"
            ),
        ))
        .await?
        .ok_or(CommerceError::Corrupt("schema check returned no row"))?;
    let present: i64 = row.try_get("", "present")?;
    Ok(usize::try_from(present).is_ok_and(|count| count == REQUIRED_OBJECTS.len()))
}

/// Creates the commerce tables if they do not exist.
///
/// When the schema is already complete this runs one read-only query and takes
/// no locks, so it is safe to call while the shop is serving traffic.
///
/// # Errors
///
/// Returns [`CommerceError::Database`] when a statement fails.
pub async fn ensure_schema(db: &Database) -> Result<(), CommerceError> {
    if schema_complete(db.connection()).await? {
        return Ok(());
    }
    let cleaned = SCHEMA_SQL
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    let tx = db.begin().await?;
    // Serialize concurrent startups; `CREATE ... IF NOT EXISTS` can still race
    // on catalog unique indexes.
    tx.query_one(Statement::from_sql_and_values(
        DatabaseBackend::Postgres,
        "SELECT pg_advisory_xact_lock($1)",
        vec![Value::from(SCHEMA_LOCK_KEY)],
    ))
    .await?;
    if schema_complete(&tx).await? {
        // Another instance finished while this one waited for the lock.
        tx.commit().await?;
        return Ok(());
    }
    for statement in cleaned.split(';') {
        let statement = statement.trim();
        if !statement.is_empty() {
            tx.execute_unprepared(statement).await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_statement_is_a_create_and_there_are_no_semicolons_inside() {
        let cleaned: String = SCHEMA_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n");
        let statements: Vec<&str> = cleaned
            .split(';')
            .map(str::trim)
            .filter(|statement| !statement.is_empty())
            .collect();
        assert!(statements.len() >= 13);
        assert_eq!(
            statements.iter().filter(|s| s.contains("INDEX")).count()
                + statements.iter().filter(|s| s.contains("TABLE")).count()
                + statements.iter().filter(|s| s.contains("SEQUENCE")).count(),
            REQUIRED_OBJECTS.len(),
            "REQUIRED_OBJECTS must list every object the schema creates"
        );
        for statement in statements {
            assert!(statement.starts_with("CREATE "), "{statement}");
            assert!(statement.contains("IF NOT EXISTS"), "{statement}");
        }
    }

    #[test]
    fn money_limits_match_the_rust_constants() {
        assert!(SCHEMA_SQL.contains(&crate::money::MAX_PRICE_MINOR.to_string()));
        assert!(SCHEMA_SQL.contains(&format!("quantity <= {}", crate::models::MAX_LINE_QUANTITY)));
        assert!(SCHEMA_SQL.contains(&format!("<= {}", crate::pricing::MAX_TAX_RATE_BPS)));
    }
}
