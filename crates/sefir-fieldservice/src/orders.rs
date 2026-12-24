//! Work orders: requests, role-aware views, lists, cancellation, and notes.

use sefir::PageQuery;
use sefir::sea_orm::{ConnectionTrait, Value};
use uuid::Uuid;

use crate::billing::load_invoice_brief;
use crate::clock::day_bounds;
use crate::db::{
    KeyCursor, NOTES, ORDERS, REVIEWS, SERVICES, cursor_clause, decode_cursor, finish_page, get,
    lock_owner, parse_uuid, st, ts,
};
use crate::error::FieldServiceError;
use crate::location::clear_grants;
use crate::models::{
    AddNote, AdminOrdersQuery, CancelRequest, CreateRequest, MyOrdersQuery, Note, Paged,
    ReviewView, ServiceBrief, TechJobsQuery, WorkOrder, WorkOrderSummary,
};
use crate::quotes::load_current_quote;
use crate::rows::{ORDER_FROM, OrderRow, order_columns, order_from_row, unsigned};
use crate::service::{FieldService, Viewer};
use crate::status::{Presence, Priority, WorkOrderStatus};

/// Most notes on one work order.
pub(crate) const MAX_NOTES: i64 = 200;

pub(crate) fn presence_of(row: &OrderRow) -> Presence {
    Presence::derive(
        row.status,
        row.technician.is_some(),
        row.en_route_at.is_some(),
    )
}

/// Whether `viewer` may see this order at all.
pub(crate) fn can_see(row: &OrderRow, viewer: &Viewer) -> bool {
    match viewer {
        Viewer::Admin => true,
        Viewer::Customer(customer) => row.customer_id == *customer,
        Viewer::Technician(id) => row.technician.as_ref().is_some_and(|tech| tech.id == *id),
    }
}

pub(crate) async fn load_order_row<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
    lock: bool,
) -> Result<Option<OrderRow>, FieldServiceError> {
    let mut sql = format!(
        "SELECT {} {ORDER_FROM} WHERE w.id = $1::uuid",
        order_columns()
    );
    if lock {
        sql.push_str(" FOR UPDATE OF w");
    }
    conn.query_one(st(&sql, vec![id.to_string().into()]))
        .await?
        .map(|row| order_from_row(&row))
        .transpose()
}

/// Loads an order the viewer is allowed to see, or reports it as not found.
pub(crate) async fn load_visible<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
    viewer: &Viewer,
    lock: bool,
) -> Result<OrderRow, FieldServiceError> {
    match load_order_row(conn, id, lock).await? {
        Some(row) if can_see(&row, viewer) => Ok(row),
        _ => Err(FieldServiceError::NotFound("work_order")),
    }
}

async fn load_notes<C: ConnectionTrait>(
    conn: &C,
    order_id: Uuid,
    viewer: &Viewer,
) -> Result<Vec<Note>, FieldServiceError> {
    let only_visible = matches!(viewer, Viewer::Customer(_));
    let rows = conn
        .query_all(st(
            &format!(
                "SELECT id::text AS id, author_role, body, customer_visible, {created} AS created_at \
                 FROM {NOTES} WHERE work_order_id = $1::uuid AND ($2 = FALSE OR customer_visible) \
                 ORDER BY created_at, id",
                created = ts("created_at")
            ),
            vec![order_id.to_string().into(), only_visible.into()],
        ))
        .await?;
    rows.iter()
        .map(|row| {
            Ok(Note {
                id: parse_uuid(&get::<String>(row, "id")?, "note id")?,
                author_role: get(row, "author_role")?,
                body: get(row, "body")?,
                customer_visible: get(row, "customer_visible")?,
                created_at: get(row, "created_at")?,
            })
        })
        .collect()
}

async fn load_review<C: ConnectionTrait>(
    conn: &C,
    order_id: Uuid,
) -> Result<Option<ReviewView>, FieldServiceError> {
    conn.query_one(st(
        &format!(
            "SELECT rating, comment, {created} AS created_at FROM {REVIEWS} WHERE work_order_id = $1::uuid",
            created = ts("created_at")
        ),
        vec![order_id.to_string().into()],
    ))
    .await?
    .map(|row| {
        Ok(ReviewView {
            rating: unsigned(get(&row, "rating")?, "rating")?,
            comment: get(&row, "comment")?,
            created_at: get(&row, "created_at")?,
        })
    })
    .transpose()
}

/// Builds the response for `viewer`. Prices are for customers and
/// administrators only; the customer account id is for administrators only.
pub(crate) async fn render_order<C: ConnectionTrait>(
    conn: &C,
    row: OrderRow,
    viewer: &Viewer,
) -> Result<WorkOrder, FieldServiceError> {
    let sees_prices = !matches!(viewer, Viewer::Technician(_));
    let (quote, invoice) = if sees_prices {
        (
            load_current_quote(conn, row.id).await?,
            load_invoice_brief(conn, row.id).await?,
        )
    } else {
        (None, None)
    };
    let notes = load_notes(conn, row.id, viewer).await?;
    let review = load_review(conn, row.id).await?;
    Ok(WorkOrder {
        id: row.id,
        number: row.number.clone(),
        status: row.status,
        presence: presence_of(&row),
        service: ServiceBrief {
            id: row.service_id,
            name: row.service_name.clone(),
        },
        title: row.title.clone(),
        description: row.description.clone(),
        priority: row.priority,
        address: row.address.clone(),
        site: row.site,
        contact_phone: row.contact_phone.clone(),
        customer_id: matches!(viewer, Viewer::Admin).then(|| row.customer_id.clone()),
        technician: row.technician.clone(),
        scheduled_start: row.scheduled_start.clone(),
        scheduled_end: row.scheduled_end.clone(),
        en_route_at: row.en_route_at.clone(),
        started_at: row.started_at.clone(),
        completed_at: row.completed_at.clone(),
        completion_summary: row.completion_summary.clone(),
        cancelled_at: row.cancelled_at.clone(),
        cancel_reason: row.cancel_reason.clone(),
        warranty_until: row.warranty_until.clone(),
        warranty_of: row.warranty_of,
        quote,
        invoice,
        notes,
        review,
        created_at: row.created_at.clone(),
    })
}

fn summary_of(row: &OrderRow, viewer: &Viewer) -> WorkOrderSummary {
    WorkOrderSummary {
        id: row.id,
        number: row.number.clone(),
        status: row.status,
        presence: presence_of(row),
        service_name: row.service_name.clone(),
        title: row.title.clone(),
        priority: row.priority,
        address: row.address.clone(),
        technician: row.technician.clone(),
        scheduled_start: row.scheduled_start.clone(),
        scheduled_end: row.scheduled_end.clone(),
        customer_id: matches!(viewer, Viewer::Admin).then(|| row.customer_id.clone()),
        created_at: row.created_at.clone(),
    }
}

/// Filters for [`FieldService::list_orders`].
#[derive(Debug, Default, Clone)]
pub(crate) struct ListFilter {
    pub status: Option<WorkOrderStatus>,
    pub day: Option<String>,
    pub technician_id: Option<Uuid>,
}

impl FieldService {
    /// Creates a service request.
    ///
    /// # Errors
    ///
    /// Returns a validation error, [`FieldServiceError::NotFound`] for an
    /// unknown service, or a conflict when the customer has too many open
    /// requests.
    pub async fn create_request(
        &self,
        customer: &str,
        input: CreateRequest,
    ) -> Result<WorkOrder, FieldServiceError> {
        input.check()?;
        let tx = self.db().begin().await?;
        lock_owner(&tx, customer).await?;
        let service = tx
            .query_one(st(
                &format!("SELECT warranty_days, active FROM {SERVICES} WHERE id = $1::uuid"),
                vec![input.service_id.to_string().into()],
            ))
            .await?
            .filter(|row| get::<bool>(row, "active").unwrap_or(false))
            .ok_or(FieldServiceError::NotFound("service"))?;
        let warranty_days: i32 = get(&service, "warranty_days")?;

        let open: i64 = tx
            .query_one(st(
                &format!(
                    "SELECT COUNT(*)::bigint AS n FROM {ORDERS} WHERE customer_id = $1 \
                     AND warranty_of IS NULL AND status NOT IN ('completed', 'cancelled')"
                ),
                vec![customer.into()],
            ))
            .await?
            .map(|row| get(&row, "n"))
            .transpose()?
            .unwrap_or(0);
        if open >= i64::from(self.config().max_open_work_orders) {
            return Err(FieldServiceError::conflict(
                "too_many_open_requests",
                "You have too many open requests. Finish or cancel one first.",
            ));
        }

        let id = Uuid::new_v4();
        tx.execute(st(
            &format!(
                "INSERT INTO {ORDERS} (id, number, customer_id, service_id, title, description, \
                 priority, address, site_lat, site_lng, contact_phone, status, warranty_days) \
                 VALUES ($1::uuid, 'WO-' || lpad(nextval('sefir_fs_work_order_seq')::text, 8, '0'), \
                 $2, $3::uuid, $4, $5, $6, $7, $8, $9, $10, 'requested', $11)"
            ),
            vec![
                id.to_string().into(),
                customer.into(),
                input.service_id.to_string().into(),
                input.title.trim().to_owned().into(),
                input.description.clone().unwrap_or_default().into(),
                input.priority.unwrap_or(Priority::Normal).as_str().into(),
                input.address.trim().to_owned().into(),
                input.site.map(|site| site.lat()).into(),
                input.site.map(|site| site.lng()).into(),
                input.contact_phone.clone().into(),
                warranty_days.into(),
            ],
        ))
        .await?;
        let row = load_order_row(&tx, id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt(
                "work order missing after insert",
            ))?;
        let order = render_order(&tx, row, &Viewer::Customer(customer.to_owned())).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Loads one work order as `viewer` sees it.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] when the order does not exist or
    /// the viewer may not see it.
    pub async fn get_order(
        &self,
        id: Uuid,
        viewer: &Viewer,
    ) -> Result<WorkOrder, FieldServiceError> {
        let row = load_visible(self.conn(), id, viewer, false).await?;
        render_order(self.conn(), row, viewer).await
    }

    pub(crate) async fn list_orders(
        &self,
        viewer: &Viewer,
        filter: ListFilter,
        query: &PageQuery,
    ) -> Result<Paged<WorkOrderSummary>, FieldServiceError> {
        let limit = query.resolve_limit()?;
        let cursor = decode_cursor(query)?;
        let mut values: Vec<Value> = Vec::new();
        let mut sql = format!("SELECT {} {ORDER_FROM} WHERE TRUE", order_columns());
        match viewer {
            Viewer::Customer(customer) => {
                values.push(customer.as_str().into());
                sql.push_str(&format!(" AND w.customer_id = ${}", values.len()));
            }
            Viewer::Technician(id) => {
                values.push(id.to_string().into());
                sql.push_str(&format!(" AND w.technician_id = ${}::uuid", values.len()));
            }
            Viewer::Admin => {}
        }
        if let Some(status) = filter.status {
            values.push(status.as_str().into());
            sql.push_str(&format!(" AND w.status = ${}", values.len()));
        }
        if let Some(technician_id) = filter.technician_id {
            values.push(technician_id.to_string().into());
            sql.push_str(&format!(" AND w.technician_id = ${}::uuid", values.len()));
        }
        if let Some(day) = &filter.day {
            let (start, end) =
                day_bounds(day, self.config().utc_offset_minutes).ok_or_else(|| {
                    let mut errors = sefir::ValidationErrors::new();
                    errors.push("day", "format", "must be a valid date as YYYY-MM-DD");
                    FieldServiceError::Validation(errors)
                })?;
            values.push(crate::clock::format_instant(start).into());
            sql.push_str(&format!(
                " AND w.scheduled_start >= ${}::timestamptz",
                values.len()
            ));
            values.push(crate::clock::format_instant(end).into());
            sql.push_str(&format!(
                " AND w.scheduled_start < ${}::timestamptz",
                values.len()
            ));
        }
        if let Some(cursor) = &cursor {
            sql.push_str(&cursor_clause("w", &mut values, cursor));
        }
        values.push(Value::from(i64::from(limit) + 1));
        sql.push_str(&format!(
            " ORDER BY w.created_at DESC, w.id DESC LIMIT ${}",
            values.len()
        ));
        let rows = self.conn().query_all(st(&sql, values)).await?;
        let mut items: Vec<(WorkOrderSummary, KeyCursor)> = Vec::with_capacity(rows.len());
        for row in &rows {
            let order = order_from_row(row)?;
            items.push((summary_of(&order, viewer), order.key.clone()));
        }
        finish_page(items, limit)
    }

    /// Lists a customer's own orders.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit` or `cursor`.
    pub async fn list_my_orders(
        &self,
        customer: &str,
        query: &MyOrdersQuery,
    ) -> Result<Paged<WorkOrderSummary>, FieldServiceError> {
        let filter = ListFilter {
            status: query.status,
            ..ListFilter::default()
        };
        self.list_orders(
            &Viewer::Customer(customer.to_owned()),
            filter,
            &query.page(),
        )
        .await
    }

    /// Lists every order for administrators.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit`, `cursor` or `day`.
    pub async fn list_all_orders(
        &self,
        query: &AdminOrdersQuery,
    ) -> Result<Paged<WorkOrderSummary>, FieldServiceError> {
        let filter = ListFilter {
            status: query.status,
            day: query.day.clone(),
            technician_id: query.technician_id,
        };
        self.list_orders(&Viewer::Admin, filter, &query.page())
            .await
    }

    /// Lists a technician's own jobs.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit`, `cursor` or `day`.
    pub async fn list_jobs(
        &self,
        technician_id: Uuid,
        query: &TechJobsQuery,
    ) -> Result<Paged<WorkOrderSummary>, FieldServiceError> {
        let filter = ListFilter {
            status: query.status,
            day: query.day.clone(),
            technician_id: None,
        };
        self.list_orders(&Viewer::Technician(technician_id), filter, &query.page())
            .await
    }

    /// Cancels an order that has not started. Customers cancel their own
    /// orders; administrators cancel any.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::InvalidTransition`] once work has started.
    pub async fn cancel_order(
        &self,
        id: Uuid,
        viewer: &Viewer,
        request: CancelRequest,
    ) -> Result<WorkOrder, FieldServiceError> {
        if matches!(viewer, Viewer::Technician(_)) {
            return Err(FieldServiceError::Forbidden);
        }
        request.check()?;
        let tx = self.db().begin().await?;
        let row = load_visible(&tx, id, viewer, true).await?;
        row.status.transition(WorkOrderStatus::Cancelled)?;
        tx.execute(st(
            &format!(
                "UPDATE {ORDERS} SET status = 'cancelled', cancelled_at = NOW(), cancel_reason = $2 \
                 WHERE id = $1::uuid"
            ),
            vec![id.to_string().into(), request.reason.map(|r| r.trim().to_owned()).into()],
        ))
        .await?;
        clear_grants(&tx, id).await?;
        let row = load_order_row(&tx, id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, viewer).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Adds a note. Customers' notes are always visible to them; technician and
    /// administrator notes are internal unless marked visible.
    ///
    /// # Errors
    ///
    /// Returns a validation error, a conflict once the order is closed or has
    /// too many notes, or not-found.
    pub async fn add_note(
        &self,
        id: Uuid,
        viewer: &Viewer,
        author: &str,
        input: AddNote,
    ) -> Result<WorkOrder, FieldServiceError> {
        input.check()?;
        let (role, visible) = match viewer {
            Viewer::Customer(_) => ("customer", true),
            Viewer::Technician(_) => ("technician", input.customer_visible.unwrap_or(false)),
            Viewer::Admin => ("admin", input.customer_visible.unwrap_or(false)),
        };
        let tx = self.db().begin().await?;
        let row = load_visible(&tx, id, viewer, true).await?;
        if row.status == WorkOrderStatus::Cancelled {
            return Err(FieldServiceError::conflict(
                "order_closed",
                "Notes cannot be added to a cancelled order.",
            ));
        }
        let count: i64 = tx
            .query_one(st(
                &format!(
                    "SELECT COUNT(*)::bigint AS n FROM {NOTES} WHERE work_order_id = $1::uuid"
                ),
                vec![id.to_string().into()],
            ))
            .await?
            .map(|row| get(&row, "n"))
            .transpose()?
            .unwrap_or(0);
        if count >= MAX_NOTES {
            return Err(FieldServiceError::conflict(
                "too_many_notes",
                "This work order has reached the note limit.",
            ));
        }
        tx.execute(st(
            &format!(
                "INSERT INTO {NOTES} (id, work_order_id, author_id, author_role, body, customer_visible) \
                 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6)"
            ),
            vec![
                Uuid::new_v4().to_string().into(),
                id.to_string().into(),
                author.into(),
                role.into(),
                input.body.trim().to_owned().into(),
                visible.into(),
            ],
        ))
        .await?;
        let row = load_order_row(&tx, id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, viewer).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::KeyCursor;
    use crate::models::TechnicianBrief;

    fn row(status: WorkOrderStatus, technician: Option<Uuid>, en_route: bool) -> OrderRow {
        OrderRow {
            id: Uuid::nil(),
            number: "WO-1".into(),
            customer_id: "alice".into(),
            service_id: Uuid::nil(),
            service_name: "Boiler".into(),
            title: "t".into(),
            description: String::new(),
            priority: Priority::Normal,
            address: "a".into(),
            site: None,
            contact_phone: None,
            status,
            technician: technician.map(|id| TechnicianBrief {
                id,
                name: "T".into(),
                rating_avg: 0.0,
                rating_count: 0,
            }),
            scheduled_start: None,
            scheduled_end: None,
            en_route_at: en_route.then(|| "2026-01-01T00:00:00Z".to_owned()),
            started_at: None,
            completed_at: None,
            cancelled_at: None,
            cancel_reason: None,
            warranty_until: None,
            in_warranty: false,
            warranty_of: None,
            completion_summary: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            key: KeyCursor {
                t: 0,
                id: Uuid::nil(),
            },
        }
    }

    #[test]
    fn visibility_is_limited_to_the_owner_the_assignee_and_admins() {
        let tech = Uuid::new_v4();
        let order = row(WorkOrderStatus::Scheduled, Some(tech), false);
        assert!(can_see(&order, &Viewer::Admin));
        assert!(can_see(&order, &Viewer::Customer("alice".into())));
        assert!(!can_see(&order, &Viewer::Customer("bob".into())));
        assert!(can_see(&order, &Viewer::Technician(tech)));
        assert!(!can_see(&order, &Viewer::Technician(Uuid::new_v4())));
        let unassigned = row(WorkOrderStatus::Requested, None, false);
        assert!(!can_see(&unassigned, &Viewer::Technician(tech)));
    }

    #[test]
    fn summaries_hide_the_customer_account_from_everyone_but_admins() {
        let order = row(WorkOrderStatus::Requested, None, false);
        assert_eq!(
            summary_of(&order, &Viewer::Admin).customer_id.as_deref(),
            Some("alice")
        );
        assert_eq!(
            summary_of(&order, &Viewer::Customer("alice".into())).customer_id,
            None
        );
        assert_eq!(
            summary_of(&order, &Viewer::Technician(Uuid::nil())).customer_id,
            None
        );
    }

    #[test]
    fn presence_is_derived_from_the_order() {
        let tech = Uuid::new_v4();
        assert_eq!(
            presence_of(&row(WorkOrderStatus::Scheduled, Some(tech), true)),
            Presence::EnRoute
        );
        assert_eq!(
            presence_of(&row(WorkOrderStatus::InProgress, Some(tech), true)),
            Presence::OnSite
        );
        assert_eq!(
            presence_of(&row(WorkOrderStatus::Requested, None, false)),
            Presence::Unassigned
        );
    }
}
