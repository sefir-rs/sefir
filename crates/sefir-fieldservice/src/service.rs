//! The field service: catalog, technicians, and the shared plumbing the other
//! modules build on.
//!
//! # Concurrency model
//!
//! Every state change runs in one PostgreSQL transaction and takes row locks in
//! a fixed order, so concurrent requests cannot deadlock:
//!
//! 1. the per-customer advisory lock (creating requests),
//! 2. the work order or invoice row,
//! 3. the technician row,
//! 4. payment rows.
//!
//! Booking a technician serializes on the technician row and re-checks the
//! calendar under that lock, so two dispatchers cannot double-book.
//!
//! Payment provider calls happen outside database transactions so a slow
//! provider cannot hold locks.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use sefir::sea_orm::{ConnectionTrait, DatabaseConnection, Value};
use sefir::{Database, PageQuery};
use sefir_commerce::payment::PaymentProvider;
use uuid::Uuid;

use crate::config::FieldServiceConfig;
use crate::db::{
    EVENTS, KeyCursor, POSITIONS, SERVICES, SKILLS, TECHNICIANS, cursor_clause, decode_cursor,
    finish_page, get, parse_uuid, st,
};
use crate::error::FieldServiceError;
use crate::models::{
    CreateService, CreateTechnician, Paged, ServiceItem, Technician, UpdateService,
    UpdateTechnician,
};
use crate::rows::{service_columns, service_from_row, technician_columns, technician_from_row};
use crate::schema::ensure_schema;
use crate::status::SharingMode;

/// How long processed webhook event ids are remembered for deduplication.
pub const WEBHOOK_EVENT_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Most technicians returned by a dispatch suggestion.
pub const MAX_SUGGESTIONS: usize = 20;

/// Who is looking at a work order. Decides which rows and fields they get.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Viewer {
    /// The customer who owns the order.
    Customer(String),
    /// The technician assigned to the order.
    Technician(Uuid),
    /// A dispatcher or administrator.
    Admin,
}

struct Inner {
    db: Database,
    config: FieldServiceConfig,
    provider: Arc<dyn PaymentProvider>,
}

/// The field service. Cloning is cheap; register one instance with
/// `App::state(...)`.
#[derive(Clone)]
pub struct FieldService {
    inner: Arc<Inner>,
}

impl fmt::Debug for FieldService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldService")
            .field("currency", &self.inner.config.currency)
            .field("provider", &self.inner.provider.name())
            .finish_non_exhaustive()
    }
}

impl FieldService {
    /// Creates the service.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Config`] for invalid settings.
    pub fn new(
        db: Database,
        config: FieldServiceConfig,
        provider: Arc<dyn PaymentProvider>,
    ) -> Result<Self, FieldServiceError> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(Inner {
                db,
                config,
                provider,
            }),
        })
    }

    /// Creates the database tables if they are missing.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Database`] when a statement fails.
    pub async fn migrate(&self) -> Result<(), FieldServiceError> {
        ensure_schema(&self.inner.db).await
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &FieldServiceConfig {
        &self.inner.config
    }

    /// Returns configuration problems that make the service unsuitable for
    /// production.
    #[must_use]
    pub fn production_issues(&self) -> Vec<&'static str> {
        let mut issues = Vec::new();
        if self.inner.provider.is_test_mode() {
            issues.push("the payment provider is a test provider that never moves real money");
        }
        issues
    }

    pub(crate) fn db(&self) -> &Database {
        &self.inner.db
    }

    pub(crate) fn conn(&self) -> &DatabaseConnection {
        self.inner.db.connection()
    }

    pub(crate) fn provider(&self) -> &Arc<dyn PaymentProvider> {
        &self.inner.provider
    }

    // ----------------------------------------------------------------- catalog

    /// Creates a service.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] for invalid input.
    pub async fn create_service(
        &self,
        input: CreateService,
    ) -> Result<ServiceItem, FieldServiceError> {
        let config = self.config();
        input.check(config.currency)?;
        let rate = input.tax_rate.unwrap_or(config.default_tax_rate);
        let sql = format!(
            "INSERT INTO {SERVICES} AS a (id, name, description, price_minor, currency, \
             tax_rate_bps, duration_minutes, warranty_days) \
             VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8) RETURNING {}",
            service_columns("a")
        );
        let row = self
            .conn()
            .query_one(st(
                &sql,
                vec![
                    Uuid::new_v4().to_string().into(),
                    input.name.trim().to_owned().into(),
                    input.description.unwrap_or_default().into(),
                    input.default_price.amount_minor().into(),
                    input.default_price.currency().code().into(),
                    i32::try_from(rate.bps()).unwrap_or(0).into(),
                    i32::try_from(input.duration_minutes).unwrap_or(60).into(),
                    i32::try_from(input.warranty_days.unwrap_or(0))
                        .unwrap_or(0)
                        .into(),
                ],
            ))
            .await?
            .ok_or(FieldServiceError::Corrupt("service insert returned no row"))?;
        Ok(service_from_row(&row)?.0)
    }

    /// Updates a service. Orders already placed keep their price and warranty.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] when the service does not exist.
    pub async fn update_service(
        &self,
        id: Uuid,
        input: UpdateService,
    ) -> Result<ServiceItem, FieldServiceError> {
        input.check(self.config().currency)?;
        let sql = format!(
            "UPDATE {SERVICES} AS a SET name = COALESCE($2, a.name), \
             description = COALESCE($3, a.description), price_minor = COALESCE($4, a.price_minor), \
             tax_rate_bps = COALESCE($5, a.tax_rate_bps), \
             duration_minutes = COALESCE($6, a.duration_minutes), \
             warranty_days = COALESCE($7, a.warranty_days), active = COALESCE($8, a.active) \
             WHERE a.id = $1::uuid RETURNING {}",
            service_columns("a")
        );
        let to_i32 = |value: Option<u32>| value.map(|v| i32::try_from(v).unwrap_or(i32::MAX));
        let row = self
            .conn()
            .query_one(st(
                &sql,
                vec![
                    id.to_string().into(),
                    input.name.map(|name| name.trim().to_owned()).into(),
                    input.description.into(),
                    input.default_price.map(|price| price.amount_minor()).into(),
                    input
                        .tax_rate
                        .map(|rate| i32::try_from(rate.bps()).unwrap_or(0))
                        .into(),
                    to_i32(input.duration_minutes).into(),
                    to_i32(input.warranty_days).into(),
                    input.active.into(),
                ],
            ))
            .await?
            .ok_or(FieldServiceError::NotFound("service"))?;
        Ok(service_from_row(&row)?.0)
    }

    /// Loads a service. Inactive services read as not found unless
    /// `include_inactive` is set.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`].
    pub async fn get_service(
        &self,
        id: Uuid,
        include_inactive: bool,
    ) -> Result<ServiceItem, FieldServiceError> {
        let sql = format!(
            "SELECT {} FROM {SERVICES} a WHERE a.id = $1::uuid",
            service_columns("a")
        );
        let row = self
            .conn()
            .query_one(st(&sql, vec![id.to_string().into()]))
            .await?
            .ok_or(FieldServiceError::NotFound("service"))?;
        let (item, _) = service_from_row(&row)?;
        if !item.active && !include_inactive {
            return Err(FieldServiceError::NotFound("service"));
        }
        Ok(item)
    }

    /// Lists services, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit` or `cursor`.
    pub async fn list_services(
        &self,
        query: &PageQuery,
        include_inactive: bool,
    ) -> Result<Paged<ServiceItem>, FieldServiceError> {
        let limit = query.resolve_limit()?;
        let cursor = decode_cursor(query)?;
        let mut values = Vec::new();
        let mut sql = format!(
            "SELECT {} FROM {SERVICES} a WHERE TRUE",
            service_columns("a")
        );
        if !include_inactive {
            sql.push_str(" AND a.active");
        }
        if let Some(cursor) = &cursor {
            sql.push_str(&cursor_clause("a", &mut values, cursor));
        }
        values.push(Value::from(i64::from(limit) + 1));
        sql.push_str(&format!(
            " ORDER BY a.created_at DESC, a.id DESC LIMIT ${}",
            values.len()
        ));
        let rows = self.conn().query_all(st(&sql, values)).await?;
        let items = rows
            .iter()
            .map(service_from_row)
            .collect::<Result<Vec<(ServiceItem, KeyCursor)>, _>>()?;
        finish_page(items, limit)
    }

    // ------------------------------------------------------------- technicians

    /// Creates a technician.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] for invalid input and a
    /// conflict when the account already is a technician.
    pub async fn create_technician(
        &self,
        input: CreateTechnician,
    ) -> Result<Technician, FieldServiceError> {
        input.check()?;
        let id = Uuid::new_v4();
        let tx = self.db().begin().await?;
        tx.execute(st(
            &format!(
                "INSERT INTO {TECHNICIANS} (id, user_id, name, phone, base_lat, base_lng) \
                 VALUES ($1::uuid, $2, $3, $4, $5, $6)"
            ),
            vec![
                id.to_string().into(),
                input.user_id.trim().to_owned().into(),
                input.name.trim().to_owned().into(),
                input.phone.clone().into(),
                input.base.map(|base| base.lat()).into(),
                input.base.map(|base| base.lng()).into(),
            ],
        ))
        .await
        .map_err(|error| {
            FieldServiceError::unique_or_db(
                error,
                FieldServiceError::conflict(
                    "technician_exists",
                    "That account already is a technician.",
                ),
            )
        })?;
        replace_skills(&tx, id, &input.skills).await?;
        let technician = load_technician(&tx, id).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(technician)
    }

    /// Updates a technician. Omitted fields stay unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] when the technician does not exist.
    pub async fn update_technician(
        &self,
        id: Uuid,
        input: UpdateTechnician,
    ) -> Result<Technician, FieldServiceError> {
        input.check()?;
        let tx = self.db().begin().await?;
        let updated = tx
            .execute(st(
                &format!(
                    "UPDATE {TECHNICIANS} SET name = COALESCE($2, name), phone = COALESCE($3, phone), \
                     base_lat = COALESCE($4, base_lat), base_lng = COALESCE($5, base_lng), \
                     active = COALESCE($6, active) WHERE id = $1::uuid"
                ),
                vec![
                    id.to_string().into(),
                    input.name.map(|name| name.trim().to_owned()).into(),
                    input.phone.into(),
                    input.base.map(|base| base.lat()).into(),
                    input.base.map(|base| base.lng()).into(),
                    input.active.into(),
                ],
            ))
            .await?;
        if updated.rows_affected() == 0 {
            return Err(FieldServiceError::NotFound("technician"));
        }
        if let Some(skills) = &input.skills {
            replace_skills(&tx, id, skills).await?;
        }
        let technician = load_technician(&tx, id).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(technician)
    }

    /// Loads a technician.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`].
    pub async fn get_technician(&self, id: Uuid) -> Result<Technician, FieldServiceError> {
        load_technician(self.conn(), id).await
    }

    /// Lists technicians, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit` or `cursor`.
    pub async fn list_technicians(
        &self,
        query: &PageQuery,
    ) -> Result<Paged<Technician>, FieldServiceError> {
        let limit = query.resolve_limit()?;
        let cursor = decode_cursor(query)?;
        let mut values = Vec::new();
        let mut sql = format!(
            "SELECT {} FROM {TECHNICIANS} t WHERE TRUE",
            technician_columns("t")
        );
        if let Some(cursor) = &cursor {
            sql.push_str(&cursor_clause("t", &mut values, cursor));
        }
        values.push(Value::from(i64::from(limit) + 1));
        sql.push_str(&format!(
            " ORDER BY t.created_at DESC, t.id DESC LIMIT ${}",
            values.len()
        ));
        let rows = self.conn().query_all(st(&sql, values)).await?;
        let items = rows
            .iter()
            .map(technician_from_row)
            .collect::<Result<Vec<(Technician, KeyCursor)>, _>>()?;
        finish_page(items, limit)
    }

    /// Finds the active technician for an account, if any.
    ///
    /// # Errors
    ///
    /// Returns a [`FieldServiceError`] on database failure.
    pub async fn technician_for_user(
        &self,
        user_id: &str,
    ) -> Result<Option<Uuid>, FieldServiceError> {
        let row = self
            .conn()
            .query_one(st(
                &format!("SELECT id::text AS id FROM {TECHNICIANS} WHERE user_id = $1 AND active"),
                vec![user_id.into()],
            ))
            .await?;
        row.map(|row| parse_uuid(&get::<String>(&row, "id")?, "technician id"))
            .transpose()
    }

    // ------------------------------------------------------------- maintenance

    /// Deletes stale technician positions and old webhook event records.
    ///
    /// # Errors
    ///
    /// Returns a [`FieldServiceError`] on database failure.
    pub async fn purge_stale(&self) -> Result<(u64, u64), FieldServiceError> {
        let positions = self
            .conn()
            .execute(st(
                &format!(
                    "DELETE FROM {POSITIONS} WHERE updated_at < NOW() - $1::float8 * INTERVAL '1 second'"
                ),
                vec![self.config().location_ttl.as_secs_f64().into()],
            ))
            .await?
            .rows_affected();
        let events = self
            .conn()
            .execute(st(
                &format!("DELETE FROM {EVENTS} WHERE received_at < NOW() - $1::float8 * INTERVAL '1 second'"),
                vec![WEBHOOK_EVENT_RETENTION.as_secs_f64().into()],
            ))
            .await?
            .rows_affected();
        Ok((positions, events))
    }

    /// Runs [`purge_stale`](Self::purge_stale) every `interval` until the
    /// returned handle is aborted.
    pub fn spawn_sweeper(&self, interval: Duration) -> tokio::task::JoinHandle<()> {
        let service = self.clone();
        let interval = interval.max(Duration::from_secs(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if let Err(error) = service.purge_stale().await {
                    tracing::warn!(%error, "field service cleanup failed");
                }
            }
        })
    }
}

async fn load_technician<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
) -> Result<Technician, FieldServiceError> {
    let sql = format!(
        "SELECT {} FROM {TECHNICIANS} t WHERE t.id = $1::uuid",
        technician_columns("t")
    );
    let row = conn
        .query_one(st(&sql, vec![id.to_string().into()]))
        .await?
        .ok_or(FieldServiceError::NotFound("technician"))?;
    Ok(technician_from_row(&row)?.0)
}

async fn replace_skills<C: ConnectionTrait>(
    conn: &C,
    technician_id: Uuid,
    skills: &[Uuid],
) -> Result<(), FieldServiceError> {
    let mut unique: Vec<Uuid> = skills.to_vec();
    unique.sort_unstable();
    unique.dedup();
    conn.execute(st(
        &format!("DELETE FROM {SKILLS} WHERE technician_id = $1::uuid"),
        vec![technician_id.to_string().into()],
    ))
    .await?;
    for (index, skill) in unique.iter().enumerate() {
        let inserted = conn
            .execute(st(
                &format!(
                    "INSERT INTO {SKILLS} (technician_id, service_id) \
                     SELECT $1::uuid, id FROM {SERVICES} WHERE id = $2::uuid"
                ),
                vec![technician_id.to_string().into(), skill.to_string().into()],
            ))
            .await?;
        if inserted.rows_affected() == 0 {
            let mut errors = sefir::ValidationErrors::new();
            errors.push(format!("skills[{index}]"), "reference", "no such service");
            return Err(FieldServiceError::Validation(errors));
        }
    }
    Ok(())
}

/// Reads a technician's sharing mode.
pub(crate) async fn sharing_mode<C: ConnectionTrait>(
    conn: &C,
    technician_id: Uuid,
    lock: bool,
) -> Result<SharingMode, FieldServiceError> {
    let mut sql = format!("SELECT location_mode FROM {TECHNICIANS} WHERE id = $1::uuid");
    if lock {
        sql.push_str(" FOR UPDATE");
    }
    let row = conn
        .query_one(st(&sql, vec![technician_id.to_string().into()]))
        .await?
        .ok_or(FieldServiceError::NotFound("technician"))?;
    SharingMode::parse(&get::<String>(&row, "location_mode")?)
        .ok_or(FieldServiceError::Corrupt("sharing mode"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewers_compare_by_identity() {
        assert_eq!(Viewer::Admin, Viewer::Admin);
        assert_ne!(Viewer::Customer("a".into()), Viewer::Customer("b".into()));
        assert_ne!(Viewer::Customer("a".into()), Viewer::Admin);
        let id = Uuid::new_v4();
        assert_eq!(Viewer::Technician(id), Viewer::Technician(id));
    }
}
