//! PostgreSQL schema.
//!
//! [`ensure_schema`] is idempotent and, once the schema is complete, takes no
//! locks, so it is safe to call from several instances while serving traffic.
//! Every object is prefixed `sefir_fs_`.
//!
//! Constraints back up the application rules: a scheduled or running job always
//! has a technician and a window, ratings stay in 1..=5, there is at most one
//! live invoice per work order and one open claim per work order, and
//! coordinates stay in range.

use sefir::Database;
use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, Statement, Value};

use crate::error::FieldServiceError;

const SCHEMA_LOCK_KEY: i64 = 0x5EF1_F1E1_0001;

/// The schema as SQL. Statements are separated by `;`; comment lines start
/// with `--`.
pub const SCHEMA_SQL: &str = r#"
-- Catalog.
CREATE TABLE IF NOT EXISTS sefir_fs_services (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    price_minor BIGINT NOT NULL CHECK (price_minor >= 0 AND price_minor <= 1000000000000),
    currency TEXT NOT NULL,
    tax_rate_bps INTEGER NOT NULL CHECK (tax_rate_bps >= 0 AND tax_rate_bps <= 10000),
    duration_minutes INTEGER NOT NULL CHECK (duration_minutes >= 15 AND duration_minutes <= 720),
    warranty_days INTEGER NOT NULL DEFAULT 0 CHECK (warranty_days >= 0 AND warranty_days <= 3650),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- Technicians. The home base is a fixed address, never a live position.
CREATE TABLE IF NOT EXISTS sefir_fs_technicians (
    id UUID PRIMARY KEY,
    user_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    phone TEXT,
    base_lat DOUBLE PRECISION CHECK (base_lat >= -90 AND base_lat <= 90),
    base_lng DOUBLE PRECISION CHECK (base_lng >= -180 AND base_lng <= 180),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    rating_sum BIGINT NOT NULL DEFAULT 0 CHECK (rating_sum >= 0),
    rating_count INTEGER NOT NULL DEFAULT 0 CHECK (rating_count >= 0),
    location_mode TEXT NOT NULL DEFAULT 'per_order' CHECK (location_mode IN ('per_order', 'blocked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK ((base_lat IS NULL) = (base_lng IS NULL))
);
CREATE TABLE IF NOT EXISTS sefir_fs_technician_skills (
    technician_id UUID NOT NULL REFERENCES sefir_fs_technicians (id) ON DELETE CASCADE,
    service_id UUID NOT NULL REFERENCES sefir_fs_services (id) ON DELETE CASCADE,
    PRIMARY KEY (technician_id, service_id)
);
-- Only the latest reported position is kept, one row per technician.
CREATE TABLE IF NOT EXISTS sefir_fs_positions (
    technician_id UUID PRIMARY KEY REFERENCES sefir_fs_technicians (id) ON DELETE CASCADE,
    lat DOUBLE PRECISION NOT NULL CHECK (lat >= -90 AND lat <= 90),
    lng DOUBLE PRECISION NOT NULL CHECK (lng >= -180 AND lng <= 180),
    accuracy_m INTEGER CHECK (accuracy_m >= 0 AND accuracy_m <= 100000),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS sefir_fs_positions_updated_idx ON sefir_fs_positions (updated_at);
-- Work orders.
CREATE SEQUENCE IF NOT EXISTS sefir_fs_work_order_seq;
CREATE TABLE IF NOT EXISTS sefir_fs_work_orders (
    id UUID PRIMARY KEY,
    number TEXT NOT NULL UNIQUE,
    customer_id TEXT NOT NULL,
    service_id UUID NOT NULL REFERENCES sefir_fs_services (id) ON DELETE RESTRICT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL CHECK (priority IN ('low', 'normal', 'urgent')),
    address TEXT NOT NULL,
    site_lat DOUBLE PRECISION CHECK (site_lat >= -90 AND site_lat <= 90),
    site_lng DOUBLE PRECISION CHECK (site_lng >= -180 AND site_lng <= 180),
    contact_phone TEXT,
    status TEXT NOT NULL CHECK (status IN ('requested', 'quoted', 'approved', 'scheduled', 'in_progress', 'completed', 'cancelled')),
    technician_id UUID REFERENCES sefir_fs_technicians (id) ON DELETE RESTRICT,
    scheduled_start TIMESTAMPTZ,
    scheduled_end TIMESTAMPTZ,
    en_route_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    completion_summary TEXT,
    cancelled_at TIMESTAMPTZ,
    cancel_reason TEXT,
    warranty_days INTEGER NOT NULL DEFAULT 0 CHECK (warranty_days >= 0 AND warranty_days <= 3650),
    warranty_until TIMESTAMPTZ,
    warranty_of UUID REFERENCES sefir_fs_work_orders (id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (scheduled_end IS NULL OR scheduled_start IS NOT NULL AND scheduled_end > scheduled_start),
    CHECK (status NOT IN ('scheduled', 'in_progress') OR (technician_id IS NOT NULL AND scheduled_start IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS sefir_fs_wo_customer_idx ON sefir_fs_work_orders (customer_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS sefir_fs_wo_listing_idx ON sefir_fs_work_orders (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS sefir_fs_wo_tech_idx ON sefir_fs_work_orders (technician_id, scheduled_start) WHERE technician_id IS NOT NULL;
-- Which work orders a technician lets the customer see their position for.
CREATE TABLE IF NOT EXISTS sefir_fs_location_grants (
    technician_id UUID NOT NULL REFERENCES sefir_fs_technicians (id) ON DELETE CASCADE,
    work_order_id UUID NOT NULL REFERENCES sefir_fs_work_orders (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (technician_id, work_order_id)
);
-- Quotes and invoices keep their own price snapshot.
CREATE TABLE IF NOT EXISTS sefir_fs_quotes (
    id UUID PRIMARY KEY,
    work_order_id UUID NOT NULL REFERENCES sefir_fs_work_orders (id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version >= 1),
    status TEXT NOT NULL CHECK (status IN ('sent', 'accepted', 'rejected', 'superseded')),
    valid_until TIMESTAMPTZ NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    net_minor BIGINT NOT NULL CHECK (net_minor >= 0),
    tax_minor BIGINT NOT NULL CHECK (tax_minor >= 0),
    gross_minor BIGINT NOT NULL CHECK (gross_minor >= 0),
    currency TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ,
    UNIQUE (work_order_id, version)
);
CREATE TABLE IF NOT EXISTS sefir_fs_quote_lines (
    quote_id UUID NOT NULL REFERENCES sefir_fs_quotes (id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('labor', 'part', 'fee')),
    description TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity >= 1 AND quantity <= 1000),
    unit_price_minor BIGINT NOT NULL CHECK (unit_price_minor >= 0),
    tax_rate_bps INTEGER NOT NULL CHECK (tax_rate_bps >= 0 AND tax_rate_bps <= 10000),
    net_minor BIGINT NOT NULL CHECK (net_minor >= 0),
    tax_minor BIGINT NOT NULL CHECK (tax_minor >= 0),
    gross_minor BIGINT NOT NULL CHECK (gross_minor >= 0),
    PRIMARY KEY (quote_id, position)
);
CREATE SEQUENCE IF NOT EXISTS sefir_fs_invoice_seq;
CREATE TABLE IF NOT EXISTS sefir_fs_invoices (
    id UUID PRIMARY KEY,
    number TEXT NOT NULL UNIQUE,
    work_order_id UUID NOT NULL REFERENCES sefir_fs_work_orders (id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('issued', 'paid', 'void')),
    net_minor BIGINT NOT NULL CHECK (net_minor >= 0),
    tax_minor BIGINT NOT NULL CHECK (tax_minor >= 0),
    gross_minor BIGINT NOT NULL CHECK (gross_minor >= 0),
    currency TEXT NOT NULL,
    needs_refund BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    paid_at TIMESTAMPTZ,
    voided_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS sefir_fs_invoice_live_idx ON sefir_fs_invoices (work_order_id) WHERE status <> 'void';
CREATE TABLE IF NOT EXISTS sefir_fs_invoice_lines (
    invoice_id UUID NOT NULL REFERENCES sefir_fs_invoices (id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('labor', 'part', 'fee')),
    description TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity >= 1 AND quantity <= 1000),
    unit_price_minor BIGINT NOT NULL CHECK (unit_price_minor >= 0),
    tax_rate_bps INTEGER NOT NULL CHECK (tax_rate_bps >= 0 AND tax_rate_bps <= 10000),
    net_minor BIGINT NOT NULL CHECK (net_minor >= 0),
    tax_minor BIGINT NOT NULL CHECK (tax_minor >= 0),
    gross_minor BIGINT NOT NULL CHECK (gross_minor >= 0),
    PRIMARY KEY (invoice_id, position)
);
-- Payments and processed webhook events.
CREATE TABLE IF NOT EXISTS sefir_fs_payments (
    id UUID PRIMARY KEY,
    invoice_id UUID NOT NULL REFERENCES sefir_fs_invoices (id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_ref TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'succeeded', 'failed', 'cancelled', 'refund_required')),
    amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
    currency TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, provider_ref)
);
CREATE INDEX IF NOT EXISTS sefir_fs_payments_invoice_idx ON sefir_fs_payments (invoice_id, created_at DESC);
CREATE TABLE IF NOT EXISTS sefir_fs_webhook_events (
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, event_id)
);
CREATE INDEX IF NOT EXISTS sefir_fs_events_received_idx ON sefir_fs_webhook_events (received_at);
-- Notes, reviews, and warranty claims.
CREATE TABLE IF NOT EXISTS sefir_fs_notes (
    id UUID PRIMARY KEY,
    work_order_id UUID NOT NULL REFERENCES sefir_fs_work_orders (id) ON DELETE CASCADE,
    author_id TEXT NOT NULL,
    author_role TEXT NOT NULL CHECK (author_role IN ('customer', 'technician', 'admin')),
    body TEXT NOT NULL,
    customer_visible BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS sefir_fs_notes_order_idx ON sefir_fs_notes (work_order_id, created_at, id);
CREATE TABLE IF NOT EXISTS sefir_fs_reviews (
    work_order_id UUID PRIMARY KEY REFERENCES sefir_fs_work_orders (id) ON DELETE CASCADE,
    technician_id UUID NOT NULL REFERENCES sefir_fs_technicians (id) ON DELETE RESTRICT,
    customer_id TEXT NOT NULL,
    rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
    comment TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS sefir_fs_claims (
    id UUID PRIMARY KEY,
    work_order_id UUID NOT NULL REFERENCES sefir_fs_work_orders (id) ON DELETE CASCADE,
    customer_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'accepted', 'rejected')),
    description TEXT NOT NULL,
    decision_note TEXT,
    followup_work_order_id UUID REFERENCES sefir_fs_work_orders (id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS sefir_fs_claim_open_idx ON sefir_fs_claims (work_order_id) WHERE status = 'open'
"#;

/// Objects whose presence means the schema is complete.
const REQUIRED_OBJECTS: &[&str] = &[
    "sefir_fs_services",
    "sefir_fs_technicians",
    "sefir_fs_technician_skills",
    "sefir_fs_positions",
    "sefir_fs_positions_updated_idx",
    "sefir_fs_work_order_seq",
    "sefir_fs_work_orders",
    "sefir_fs_wo_customer_idx",
    "sefir_fs_wo_listing_idx",
    "sefir_fs_wo_tech_idx",
    "sefir_fs_location_grants",
    "sefir_fs_quotes",
    "sefir_fs_quote_lines",
    "sefir_fs_invoice_seq",
    "sefir_fs_invoices",
    "sefir_fs_invoice_live_idx",
    "sefir_fs_invoice_lines",
    "sefir_fs_payments",
    "sefir_fs_payments_invoice_idx",
    "sefir_fs_webhook_events",
    "sefir_fs_events_received_idx",
    "sefir_fs_notes",
    "sefir_fs_notes_order_idx",
    "sefir_fs_reviews",
    "sefir_fs_claims",
    "sefir_fs_claim_open_idx",
];

async fn schema_complete<C: ConnectionTrait>(conn: &C) -> Result<bool, FieldServiceError> {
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
        .ok_or(FieldServiceError::Corrupt("schema check returned no row"))?;
    let present: i64 = row.try_get("", "present")?;
    Ok(usize::try_from(present).is_ok_and(|count| count == REQUIRED_OBJECTS.len()))
}

/// Creates the field service tables if they do not exist.
///
/// # Errors
///
/// Returns [`FieldServiceError::Database`] when a statement fails.
pub async fn ensure_schema(db: &Database) -> Result<(), FieldServiceError> {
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

    fn statements() -> Vec<String> {
        SCHEMA_SQL
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .split(';')
            .map(|statement| statement.trim().to_owned())
            .filter(|statement| !statement.is_empty())
            .collect()
    }

    #[test]
    fn every_statement_is_an_idempotent_create() {
        for statement in statements() {
            assert!(statement.starts_with("CREATE "), "{statement}");
            assert!(statement.contains("IF NOT EXISTS"), "{statement}");
        }
    }

    #[test]
    fn required_objects_match_what_the_schema_creates() {
        let created: Vec<String> = statements()
            .iter()
            .map(|statement| {
                let after = statement.split("IF NOT EXISTS").nth(1).unwrap_or("");
                after.split_whitespace().next().unwrap_or("").to_owned()
            })
            .collect();
        let mut required: Vec<&str> = REQUIRED_OBJECTS.to_vec();
        let mut found: Vec<&str> = created.iter().map(String::as_str).collect();
        required.sort_unstable();
        found.sort_unstable();
        assert_eq!(
            found, required,
            "REQUIRED_OBJECTS must list every object the schema creates"
        );
    }

    #[test]
    fn limits_match_the_rust_constants() {
        assert!(SCHEMA_SQL.contains(&sefir_commerce::money::MAX_PRICE_MINOR.to_string()));
        assert!(SCHEMA_SQL.contains(&format!("quantity <= {}", crate::models::MAX_LINE_QUANTITY)));
        assert!(SCHEMA_SQL.contains(&format!("<= {}", sefir_commerce::pricing::MAX_TAX_RATE_BPS)));
    }
}
