//! Privacy-aware technician location.
//!
//! Rules, in order of strength:
//!
//! 1. A technician who chose `blocked` is never shown. Choosing it deletes
//!    every permission and the stored position.
//! 2. Otherwise a position is shown to a customer only for a job the technician
//!    allowed (`PUT .../sharing`), only while the technician is travelling to
//!    it, and only while the position is fresh.
//! 3. Permissions end by themselves when the technician starts work, the job
//!    is unscheduled or cancelled, or the job finishes.
//! 4. Administrators get no live position; dispatch uses fixed home bases.
//!
//! The customer endpoint answers `shared: false` for every reason, so it never
//! reveals whether a technician blocked sharing or simply has not allowed it.
//! Which jobs the technician is on, and whether they are `on_site`, stays
//! visible in lists regardless (`presence`).

use sefir::sea_orm::ConnectionTrait;
use uuid::Uuid;

use crate::db::{GRANTS, POSITIONS, TECHNICIANS, get, parse_uuid, st, ts};
use crate::error::FieldServiceError;
use crate::geo::{travel_minutes, whole_metres};
use crate::models::{
    LocationView, PositionResult, PositionUpdate, PrivacyView, SetPrivacy, SetSharing,
};
use crate::orders::{load_order_row, load_visible};
use crate::service::{FieldService, Viewer, sharing_mode};
use crate::status::{SharingMode, WorkOrderStatus};

/// Withdraws every permission for an order.
pub(crate) async fn clear_grants<C: ConnectionTrait>(
    conn: &C,
    order_id: Uuid,
) -> Result<(), FieldServiceError> {
    conn.execute(st(
        &format!("DELETE FROM {GRANTS} WHERE work_order_id = $1::uuid"),
        vec![order_id.to_string().into()],
    ))
    .await?;
    Ok(())
}

/// What a customer is told when no position is available.
pub(crate) const fn hidden() -> LocationView {
    LocationView {
        shared: false,
        point: None,
        accuracy_m: None,
        updated_at: None,
        distance_m: None,
        eta_minutes: None,
    }
}

impl FieldService {
    /// Reads a technician's sharing preference and current permissions.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] for an unknown technician.
    pub async fn get_privacy(&self, technician_id: Uuid) -> Result<PrivacyView, FieldServiceError> {
        let mode = sharing_mode(self.conn(), technician_id, false).await?;
        let rows = self
            .conn()
            .query_all(st(
                &format!(
                    "SELECT work_order_id::text AS id FROM {GRANTS} WHERE technician_id = $1::uuid \
                     ORDER BY created_at, work_order_id"
                ),
                vec![technician_id.to_string().into()],
            ))
            .await?;
        let shared_work_orders = rows
            .iter()
            .map(|row| parse_uuid(&get::<String>(row, "id")?, "work order id"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PrivacyView {
            mode,
            shared_work_orders,
        })
    }

    /// Sets the preference. `blocked` withdraws every permission and deletes the
    /// stored position immediately.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] for an unknown technician.
    pub async fn set_privacy(
        &self,
        technician_id: Uuid,
        input: SetPrivacy,
    ) -> Result<PrivacyView, FieldServiceError> {
        let tx = self.db().begin().await?;
        sharing_mode(&tx, technician_id, true).await?;
        tx.execute(st(
            &format!("UPDATE {TECHNICIANS} SET location_mode = $2 WHERE id = $1::uuid"),
            vec![technician_id.to_string().into(), input.mode.as_str().into()],
        ))
        .await?;
        if input.mode == SharingMode::Blocked {
            tx.execute(st(
                &format!("DELETE FROM {GRANTS} WHERE technician_id = $1::uuid"),
                vec![technician_id.to_string().into()],
            ))
            .await?;
            tx.execute(st(
                &format!("DELETE FROM {POSITIONS} WHERE technician_id = $1::uuid"),
                vec![technician_id.to_string().into()],
            ))
            .await?;
        }
        tx.commit().await.map_err(FieldServiceError::from)?;
        self.get_privacy(technician_id).await
    }

    /// Allows or withdraws sharing for one job.
    ///
    /// # Errors
    ///
    /// Returns a conflict when sharing is blocked or the job is not scheduled,
    /// and not-found when the job is not the technician's.
    pub async fn set_sharing(
        &self,
        order_id: Uuid,
        technician_id: Uuid,
        input: SetSharing,
    ) -> Result<PrivacyView, FieldServiceError> {
        let tx = self.db().begin().await?;
        let row = load_visible(&tx, order_id, &Viewer::Technician(technician_id), true).await?;
        let mode = sharing_mode(&tx, technician_id, true).await?;
        if input.share {
            if mode == SharingMode::Blocked {
                return Err(FieldServiceError::conflict(
                    "location_sharing_blocked",
                    "Location sharing is turned off in your privacy settings.",
                ));
            }
            if row.status != WorkOrderStatus::Scheduled {
                return Err(FieldServiceError::conflict(
                    "not_scheduled",
                    "Location can only be shared for a scheduled job.",
                ));
            }
            tx.execute(st(
                &format!(
                    "INSERT INTO {GRANTS} (technician_id, work_order_id) VALUES ($1::uuid, $2::uuid) \
                     ON CONFLICT DO NOTHING"
                ),
                vec![technician_id.to_string().into(), order_id.to_string().into()],
            ))
            .await?;
        } else {
            tx.execute(st(
                &format!("DELETE FROM {GRANTS} WHERE technician_id = $1::uuid AND work_order_id = $2::uuid"),
                vec![technician_id.to_string().into(), order_id.to_string().into()],
            ))
            .await?;
        }
        tx.commit().await.map_err(FieldServiceError::from)?;
        self.get_privacy(technician_id).await
    }

    /// Stores the technician's latest position, but only while at least one
    /// travelling job has been allowed. Otherwise nothing is kept and any older
    /// position is deleted.
    ///
    /// # Errors
    ///
    /// Returns a validation error for an invalid coordinate.
    pub async fn report_position(
        &self,
        technician_id: Uuid,
        input: PositionUpdate,
    ) -> Result<PositionResult, FieldServiceError> {
        let point = input.check()?;
        let tx = self.db().begin().await?;
        let mode = sharing_mode(&tx, technician_id, true).await?;
        let allowed = mode != SharingMode::Blocked
            && tx
                .query_one(st(
                    &format!(
                        "SELECT 1 AS one FROM {GRANTS} g JOIN sefir_fs_work_orders o ON o.id = g.work_order_id \
                         WHERE g.technician_id = $1::uuid AND o.technician_id = $1::uuid \
                         AND o.status = 'scheduled' AND o.en_route_at IS NOT NULL LIMIT 1"
                    ),
                    vec![technician_id.to_string().into()],
                ))
                .await?
                .is_some();
        if !allowed {
            tx.execute(st(
                &format!("DELETE FROM {POSITIONS} WHERE technician_id = $1::uuid"),
                vec![technician_id.to_string().into()],
            ))
            .await?;
            tx.commit().await.map_err(FieldServiceError::from)?;
            return Ok(PositionResult { stored: false });
        }
        tx.execute(st(
            &format!(
                "INSERT INTO {POSITIONS} (technician_id, lat, lng, accuracy_m, updated_at) \
                 VALUES ($1::uuid, $2, $3, $4, NOW()) \
                 ON CONFLICT (technician_id) DO UPDATE SET lat = EXCLUDED.lat, lng = EXCLUDED.lng, \
                 accuracy_m = EXCLUDED.accuracy_m, updated_at = NOW()"
            ),
            vec![
                technician_id.to_string().into(),
                point.lat().into(),
                point.lng().into(),
                input
                    .accuracy_m
                    .map(|m| i32::try_from(m).unwrap_or(i32::MAX))
                    .into(),
            ],
        ))
        .await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(PositionResult { stored: true })
    }

    /// What the customer may see of their technician's position.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::NotFound`] for orders that are not theirs.
    pub async fn customer_location(
        &self,
        order_id: Uuid,
        customer: &str,
    ) -> Result<LocationView, FieldServiceError> {
        let viewer = Viewer::Customer(customer.to_owned());
        let Some(row) = load_order_row(self.conn(), order_id, false).await? else {
            return Err(FieldServiceError::NotFound("work_order"));
        };
        if !crate::orders::can_see(&row, &viewer) {
            return Err(FieldServiceError::NotFound("work_order"));
        }
        let (Some(technician), WorkOrderStatus::Scheduled, Some(_)) = (
            row.technician.as_ref(),
            row.status,
            row.en_route_at.as_ref(),
        ) else {
            return Ok(hidden());
        };
        let Some(position) = self
            .conn()
            .query_one(st(
                &format!(
                    "SELECT p.lat AS lat, p.lng AS lng, p.accuracy_m AS accuracy_m, \
                     {updated} AS updated_at FROM {POSITIONS} p \
                     JOIN {TECHNICIANS} t ON t.id = p.technician_id \
                     JOIN {GRANTS} g ON g.technician_id = p.technician_id AND g.work_order_id = $1::uuid \
                     WHERE p.technician_id = $2::uuid AND t.location_mode <> 'blocked' \
                     AND p.updated_at > NOW() - $3::float8 * INTERVAL '1 second'",
                    updated = ts("p.updated_at")
                ),
                vec![
                    order_id.to_string().into(),
                    technician.id.to_string().into(),
                    self.config().location_ttl.as_secs_f64().into(),
                ],
            ))
            .await?
        else {
            return Ok(hidden());
        };
        let point = crate::geo::GeoPoint::new(get(&position, "lat")?, get(&position, "lng")?)
            .map_err(|_| FieldServiceError::Corrupt("stored position"))?;
        let distance = row.site.map(|site| point.distance_m(site));
        Ok(LocationView {
            shared: true,
            point: Some(point),
            accuracy_m: get::<Option<i32>>(&position, "accuracy_m")?
                .and_then(|m| u32::try_from(m).ok()),
            updated_at: get(&position, "updated_at")?,
            distance_m: distance.map(whole_metres),
            eta_minutes: distance
                .map(|metres| travel_minutes(metres, self.config().assumed_speed_kmh)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hidden_view_reveals_nothing() {
        let view = hidden();
        assert!(!view.shared);
        assert!(view.point.is_none() && view.accuracy_m.is_none() && view.updated_at.is_none());
        assert!(view.distance_m.is_none() && view.eta_minutes.is_none());
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["shared"], false);
    }
}
