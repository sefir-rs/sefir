//! Reviews and warranty claims.

use sefir::PageQuery;
use sefir::sea_orm::{ConnectionTrait, Value};
use uuid::Uuid;

use crate::db::{
    CLAIMS, KeyCursor, ORDERS, REVIEWS, TECHNICIANS, cursor_clause, decode_cursor, finish_page,
    get, micros, opt_uuid, parse_uuid, st, ts,
};
use crate::error::FieldServiceError;
use crate::models::{Claim, CreateClaim, CreateReview, DecideClaim, Paged, ReviewView, WorkOrder};
use crate::orders::{load_order_row, load_visible, render_order};
use crate::service::{FieldService, Viewer};
use crate::status::{ClaimStatus, WorkOrderStatus};

const CLAIM_COLUMNS: &str = "c.id::text AS id, c.work_order_id::text AS work_order_id, \
     c.status AS status, c.description AS description, c.decision_note AS decision_note, \
     c.followup_work_order_id::text AS followup_work_order_id";

fn claim_select(extra_where: &str) -> String {
    format!(
        "SELECT {CLAIM_COLUMNS}, {created} AS created_at, {decided} AS decided_at, \
         {micros} AS created_micros FROM {CLAIMS} c WHERE {extra_where}",
        created = ts("c.created_at"),
        decided = ts("c.decided_at"),
        micros = micros("c.created_at"),
    )
}

fn claim_from_row(
    row: &sefir::sea_orm::QueryResult,
) -> Result<(Claim, KeyCursor), FieldServiceError> {
    let id = parse_uuid(&get::<String>(row, "id")?, "claim id")?;
    let claim = Claim {
        id,
        work_order_id: parse_uuid(&get::<String>(row, "work_order_id")?, "work order id")?,
        status: ClaimStatus::parse(&get::<String>(row, "status")?)
            .ok_or(FieldServiceError::Corrupt("claim status"))?,
        description: get(row, "description")?,
        decision_note: get(row, "decision_note")?,
        followup_work_order_id: opt_uuid(get(row, "followup_work_order_id")?, "follow-up id")?,
        created_at: get(row, "created_at")?,
        decided_at: get(row, "decided_at")?,
    };
    Ok((
        claim,
        KeyCursor {
            t: get(row, "created_micros")?,
            id,
        },
    ))
}

impl FieldService {
    /// Rates a finished visit. One review per order, customers only.
    ///
    /// # Errors
    ///
    /// Returns a conflict unless the order is completed and not yet reviewed.
    pub async fn create_review(
        &self,
        order_id: Uuid,
        customer: &str,
        input: CreateReview,
    ) -> Result<WorkOrder, FieldServiceError> {
        input.check()?;
        let viewer = Viewer::Customer(customer.to_owned());
        let tx = self.db().begin().await?;
        let row = load_visible(&tx, order_id, &viewer, true).await?;
        if row.status != WorkOrderStatus::Completed {
            return Err(FieldServiceError::conflict(
                "order_not_completed",
                "Only completed work can be reviewed.",
            ));
        }
        let technician = row.technician.as_ref().ok_or(FieldServiceError::Corrupt(
            "completed order without technician",
        ))?;
        tx.query_one(st(
            &format!("SELECT 1 AS one FROM {TECHNICIANS} WHERE id = $1::uuid FOR UPDATE"),
            vec![technician.id.to_string().into()],
        ))
        .await?;
        let rating = i32::try_from(input.rating).unwrap_or(5);
        tx.execute(st(
            &format!(
                "INSERT INTO {REVIEWS} (work_order_id, technician_id, customer_id, rating, comment) \
                 VALUES ($1::uuid, $2::uuid, $3, $4, $5)"
            ),
            vec![
                order_id.to_string().into(),
                technician.id.to_string().into(),
                customer.into(),
                rating.into(),
                input.comment.clone().map(|c| c.trim().to_owned()).filter(|c| !c.is_empty()).into(),
            ],
        ))
        .await
        .map_err(|error| {
            FieldServiceError::unique_or_db(
                error,
                FieldServiceError::conflict("already_reviewed", "This visit has already been reviewed."),
            )
        })?;
        tx.execute(st(
            &format!(
                "UPDATE {TECHNICIANS} SET rating_sum = rating_sum + $2, rating_count = rating_count + 1 \
                 WHERE id = $1::uuid"
            ),
            vec![technician.id.to_string().into(), i64::from(rating).into()],
        ))
        .await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &viewer).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Reads the review for an order the viewer may see.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] when there is none.
    pub async fn get_review(
        &self,
        order_id: Uuid,
        viewer: &Viewer,
    ) -> Result<ReviewView, FieldServiceError> {
        let order = self.get_order(order_id, viewer).await?;
        order.review.ok_or(FieldServiceError::NotFound("review"))
    }

    /// Opens a warranty claim on a completed order that is still covered.
    ///
    /// # Errors
    ///
    /// Returns a conflict when the order is not completed, the warranty has
    /// ended, or a claim is already open.
    pub async fn create_claim(
        &self,
        order_id: Uuid,
        customer: &str,
        input: CreateClaim,
    ) -> Result<Claim, FieldServiceError> {
        input.check()?;
        let viewer = Viewer::Customer(customer.to_owned());
        let tx = self.db().begin().await?;
        let row = load_visible(&tx, order_id, &viewer, true).await?;
        if row.status != WorkOrderStatus::Completed || row.warranty_of.is_some() {
            return Err(FieldServiceError::conflict(
                "not_claimable",
                "Only completed original work can be claimed under warranty.",
            ));
        }
        if !row.in_warranty {
            return Err(FieldServiceError::conflict(
                "warranty_expired",
                "The warranty for this work has ended or never applied.",
            ));
        }
        let id = Uuid::new_v4();
        tx.execute(st(
            &format!(
                "INSERT INTO {CLAIMS} (id, work_order_id, customer_id, status, description) \
                 VALUES ($1::uuid, $2::uuid, $3, 'open', $4)"
            ),
            vec![
                id.to_string().into(),
                order_id.to_string().into(),
                customer.into(),
                input.description.trim().to_owned().into(),
            ],
        ))
        .await
        .map_err(|error| {
            FieldServiceError::unique_or_db(
                error,
                FieldServiceError::conflict("claim_open", "A claim for this work is already open."),
            )
        })?;
        let claim = load_claim(&tx, id).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(claim)
    }

    /// Accepts a claim and creates a follow-up work order, already approved so
    /// it can be scheduled right away. Follow-ups are never billed.
    ///
    /// # Errors
    ///
    /// Returns a conflict when the claim is already decided.
    pub async fn accept_claim(
        &self,
        claim_id: Uuid,
        input: DecideClaim,
    ) -> Result<Claim, FieldServiceError> {
        input.check()?;
        let tx = self.db().begin().await?;
        let (original_id, description) = lock_open_claim(&tx, claim_id).await?;
        let original = load_order_row(&tx, original_id, true)
            .await?
            .ok_or(FieldServiceError::Corrupt("claim without work order"))?;
        let followup = Uuid::new_v4();
        tx.execute(st(
            &format!(
                "INSERT INTO {ORDERS} (id, number, customer_id, service_id, title, description, \
                 priority, address, site_lat, site_lng, contact_phone, status, warranty_of) \
                 SELECT $1::uuid, 'WO-' || lpad(nextval('sefir_fs_work_order_seq')::text, 8, '0'), \
                 customer_id, service_id, 'Warranty: ' || left(title, 100), $3, 'urgent', address, \
                 site_lat, site_lng, contact_phone, 'approved', id FROM {ORDERS} WHERE id = $2::uuid"
            ),
            vec![
                followup.to_string().into(),
                original.id.to_string().into(),
                description.into(),
            ],
        ))
        .await?;
        tx.execute(st(
            &format!(
                "UPDATE {CLAIMS} SET status = 'accepted', decision_note = $2, decided_at = NOW(), \
                 followup_work_order_id = $3::uuid WHERE id = $1::uuid"
            ),
            vec![
                claim_id.to_string().into(),
                input
                    .note
                    .clone()
                    .map(|n| n.trim().to_owned())
                    .filter(|n| !n.is_empty())
                    .into(),
                followup.to_string().into(),
            ],
        ))
        .await?;
        let claim = load_claim(&tx, claim_id).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(claim)
    }

    /// Rejects a claim.
    ///
    /// # Errors
    ///
    /// Returns a conflict when the claim is already decided.
    pub async fn reject_claim(
        &self,
        claim_id: Uuid,
        input: DecideClaim,
    ) -> Result<Claim, FieldServiceError> {
        input.check()?;
        let tx = self.db().begin().await?;
        lock_open_claim(&tx, claim_id).await?;
        tx.execute(st(
            &format!(
                "UPDATE {CLAIMS} SET status = 'rejected', decision_note = $2, decided_at = NOW() \
                 WHERE id = $1::uuid"
            ),
            vec![
                claim_id.to_string().into(),
                input
                    .note
                    .map(|n| n.trim().to_owned())
                    .filter(|n| !n.is_empty())
                    .into(),
            ],
        ))
        .await?;
        let claim = load_claim(&tx, claim_id).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(claim)
    }

    /// Loads a claim as `viewer` may see it.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] for unknown claims and other
    /// customers' claims.
    pub async fn get_claim(&self, id: Uuid, viewer: &Viewer) -> Result<Claim, FieldServiceError> {
        let claim = load_claim(self.conn(), id).await?;
        self.get_order(claim.work_order_id, viewer)
            .await
            .map_err(|_| FieldServiceError::NotFound("claim"))?;
        Ok(claim)
    }

    /// Lists claims; customers see only their own.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid `limit` or `cursor`.
    pub async fn list_claims(
        &self,
        viewer: &Viewer,
        status: Option<ClaimStatus>,
        query: &PageQuery,
    ) -> Result<Paged<Claim>, FieldServiceError> {
        let limit = query.resolve_limit()?;
        let cursor = decode_cursor(query)?;
        let mut values: Vec<Value> = Vec::new();
        let mut filter = String::from("TRUE");
        if let Viewer::Customer(customer) = viewer {
            values.push(customer.as_str().into());
            filter.push_str(&format!(" AND c.customer_id = ${}", values.len()));
        }
        if let Some(status) = status {
            values.push(status.as_str().into());
            filter.push_str(&format!(" AND c.status = ${}", values.len()));
        }
        if let Some(cursor) = &cursor {
            filter.push_str(&cursor_clause("c", &mut values, cursor));
        }
        values.push(Value::from(i64::from(limit) + 1));
        let sql = format!(
            "{} ORDER BY c.created_at DESC, c.id DESC LIMIT ${}",
            claim_select(&filter),
            values.len()
        );
        let rows = self.conn().query_all(st(&sql, values)).await?;
        let items = rows
            .iter()
            .map(claim_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        finish_page(items, limit)
    }
}

async fn load_claim<C: ConnectionTrait>(conn: &C, id: Uuid) -> Result<Claim, FieldServiceError> {
    let sql = claim_select("c.id = $1::uuid");
    let row = conn
        .query_one(st(&sql, vec![id.to_string().into()]))
        .await?
        .ok_or(FieldServiceError::NotFound("claim"))?;
    Ok(claim_from_row(&row)?.0)
}

async fn lock_open_claim<C: ConnectionTrait>(
    conn: &C,
    id: Uuid,
) -> Result<(Uuid, String), FieldServiceError> {
    let row = conn
        .query_one(st(
            &format!(
                "SELECT work_order_id::text AS work_order_id, status, description FROM {CLAIMS} \
                 WHERE id = $1::uuid FOR UPDATE"
            ),
            vec![id.to_string().into()],
        ))
        .await?
        .ok_or(FieldServiceError::NotFound("claim"))?;
    if get::<String>(&row, "status")? != ClaimStatus::Open.as_str() {
        return Err(FieldServiceError::conflict(
            "claim_decided",
            "This claim has already been decided.",
        ));
    }
    Ok((
        parse_uuid(&get::<String>(&row, "work_order_id")?, "work order id")?,
        get(&row, "description")?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_queries_select_every_mapped_column() {
        let sql = claim_select("TRUE");
        for column in [
            "id",
            "work_order_id",
            "status",
            "description",
            "decision_note",
            "followup_work_order_id",
            "created_at",
            "decided_at",
            "created_micros",
        ] {
            assert!(sql.contains(&format!("AS {column}")), "{column}");
        }
    }
}
