//! Dispatch: booking, suggestions, and the technician's visit lifecycle.

use sefir::sea_orm::ConnectionTrait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::clock::{day_containing, format_instant, now, parse_instant};
use crate::db::{ORDERS, TECHNICIANS, get, parse_uuid, st};
use crate::error::FieldServiceError;
use crate::geo::{GeoPoint, travel_minutes, whole_metres};
use crate::location::clear_grants;
use crate::models::{
    CompleteRequest, MAX_WINDOW_MINUTES, ScheduleRequest, SuggestQuery, Suggestion,
    TechnicianBrief, WorkOrder,
};
use crate::orders::{load_order_row, render_order};
use crate::rows::{rating_avg, unsigned};
use crate::service::{FieldService, MAX_SUGGESTIONS, Viewer};
use crate::status::WorkOrderStatus;

/// A window may start this long before "now" to allow for clock drift.
const START_GRACE: Duration = Duration::minutes(5);

fn field_error(field: &str, message: &str) -> FieldServiceError {
    let mut errors = sefir::ValidationErrors::new();
    errors.push(field, "format", message);
    FieldServiceError::Validation(errors)
}

/// Validates and parses a booking window.
pub(crate) fn check_window(
    start: &str,
    end: &str,
    current: OffsetDateTime,
) -> Result<(OffsetDateTime, OffsetDateTime), FieldServiceError> {
    let start = parse_instant(start)
        .ok_or_else(|| field_error("start", "must be an RFC 3339 timestamp"))?;
    let end =
        parse_instant(end).ok_or_else(|| field_error("end", "must be an RFC 3339 timestamp"))?;
    if end <= start {
        return Err(field_error("end", "must be after start"));
    }
    if end - start > Duration::minutes(MAX_WINDOW_MINUTES) {
        return Err(field_error(
            "end",
            "the window may be at most 12 hours long",
        ));
    }
    if start < current - START_GRACE {
        return Err(field_error("start", "must not be in the past"));
    }
    Ok((start, end))
}

/// Orders technicians for a job: free ones first, then nearest, then best rated.
pub(crate) fn rank(suggestions: &mut [Suggestion]) {
    suggestions.sort_by(|a, b| {
        let free = |s: &Suggestion| u8::from(s.free_in_window != Some(true));
        free(a)
            .cmp(&free(b))
            .then_with(|| match (a.distance_m, b.distance_m) {
                (Some(x), Some(y)) => x.cmp(&y),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            })
            .then_with(|| b.technician.rating_avg.total_cmp(&a.technician.rating_avg))
            .then_with(|| a.jobs_that_day.cmp(&b.jobs_that_day))
            .then_with(|| a.technician.name.cmp(&b.technician.name))
    });
}

impl FieldService {
    /// Books a technician for an approved order.
    ///
    /// The calendar is re-checked under the technician's row lock, so two
    /// dispatchers can never double-book.
    ///
    /// # Errors
    ///
    /// Returns a validation error for a bad window, a conflict when the
    /// technician is inactive, lacks the skill, or is busy, and
    /// [`FieldServiceError::InvalidTransition`] unless the order is approved.
    pub async fn schedule_order(
        &self,
        order_id: Uuid,
        input: ScheduleRequest,
    ) -> Result<WorkOrder, FieldServiceError> {
        input.check()?;
        let (start, end) = check_window(&input.start, &input.end, now())?;
        let tx = self.db().begin().await?;
        let row = load_order_row(&tx, order_id, true)
            .await?
            .ok_or(FieldServiceError::NotFound("work_order"))?;
        row.status.transition(WorkOrderStatus::Scheduled)?;

        let technician = tx
            .query_one(st(
                &format!("SELECT active FROM {TECHNICIANS} WHERE id = $1::uuid FOR UPDATE"),
                vec![input.technician_id.to_string().into()],
            ))
            .await?
            .ok_or(FieldServiceError::NotFound("technician"))?;
        if !get::<bool>(&technician, "active")? {
            return Err(FieldServiceError::conflict(
                "technician_inactive",
                "That technician is not available for scheduling.",
            ));
        }
        let skilled = tx
            .query_one(st(
                "SELECT 1 AS one FROM sefir_fs_technician_skills WHERE technician_id = $1::uuid AND service_id = $2::uuid",
                vec![input.technician_id.to_string().into(), row.service_id.to_string().into()],
            ))
            .await?
            .is_some();
        if !skilled {
            return Err(FieldServiceError::conflict(
                "technician_lacks_skill",
                "That technician does not offer this service.",
            ));
        }
        let busy = tx
            .query_one(st(
                &format!(
                    "SELECT 1 AS one FROM {ORDERS} WHERE technician_id = $1::uuid AND id <> $2::uuid \
                     AND status IN ('scheduled', 'in_progress') \
                     AND scheduled_start < $4::timestamptz AND scheduled_end > $3::timestamptz LIMIT 1"
                ),
                vec![
                    input.technician_id.to_string().into(),
                    order_id.to_string().into(),
                    format_instant(start).into(),
                    format_instant(end).into(),
                ],
            ))
            .await?
            .is_some();
        if busy {
            return Err(FieldServiceError::conflict(
                "schedule_conflict",
                "The technician already has a job in that window.",
            ));
        }
        tx.execute(st(
            &format!(
                "UPDATE {ORDERS} SET status = 'scheduled', technician_id = $2::uuid, \
                 scheduled_start = $3::timestamptz, scheduled_end = $4::timestamptz, en_route_at = NULL \
                 WHERE id = $1::uuid"
            ),
            vec![
                order_id.to_string().into(),
                input.technician_id.to_string().into(),
                format_instant(start).into(),
                format_instant(end).into(),
            ],
        ))
        .await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &Viewer::Admin).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Releases a booking; the order returns to `approved`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::InvalidTransition`] unless the order is scheduled.
    pub async fn unschedule_order(&self, order_id: Uuid) -> Result<WorkOrder, FieldServiceError> {
        let tx = self.db().begin().await?;
        let row = load_order_row(&tx, order_id, true)
            .await?
            .ok_or(FieldServiceError::NotFound("work_order"))?;
        row.status.transition(WorkOrderStatus::Approved)?;
        tx.execute(st(
            &format!(
                "UPDATE {ORDERS} SET status = 'approved', technician_id = NULL, scheduled_start = NULL, \
                 scheduled_end = NULL, en_route_at = NULL WHERE id = $1::uuid"
            ),
            vec![order_id.to_string().into()],
        ))
        .await?;
        clear_grants(&tx, order_id).await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &Viewer::Admin).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Ranks the technicians who could take an order.
    ///
    /// Distances use each technician's fixed home base, never a live position.
    ///
    /// # Errors
    ///
    /// Returns a validation error for a bad window or [`FieldServiceError::NotFound`].
    pub async fn suggest_technicians(
        &self,
        order_id: Uuid,
        query: SuggestQuery,
    ) -> Result<Vec<Suggestion>, FieldServiceError> {
        let window = match (&query.start, &query.end) {
            (Some(start), Some(end)) => Some(check_window(start, end, now())?),
            (None, None) => None,
            _ => return Err(field_error("end", "start and end must be given together")),
        };
        let row = load_order_row(self.conn(), order_id, false)
            .await?
            .ok_or(FieldServiceError::NotFound("work_order"))?;
        if row.status.is_terminal() {
            return Err(FieldServiceError::conflict(
                "order_closed",
                "Closed orders cannot be dispatched.",
            ));
        }
        let anchor = window.map_or_else(now, |(start, _)| start);
        let (day_start, day_end) = day_containing(anchor, self.config().utc_offset_minutes)
            .ok_or(FieldServiceError::Corrupt("day bounds"))?;
        let (window_start, window_end) = window.unwrap_or((anchor, anchor));
        let rows = self
            .conn()
            .query_all(st(
                &format!(
                    "SELECT t.id::text AS id, t.name AS name, t.rating_sum AS rating_sum, \
                     t.rating_count AS rating_count, t.base_lat AS base_lat, t.base_lng AS base_lng, \
                     (SELECT COUNT(*) FROM {ORDERS} o WHERE o.technician_id = t.id \
                        AND o.status IN ('scheduled', 'in_progress') \
                        AND o.scheduled_start >= $2::timestamptz AND o.scheduled_start < $3::timestamptz)::bigint AS jobs, \
                     EXISTS (SELECT 1 FROM {ORDERS} o WHERE o.technician_id = t.id \
                        AND o.status IN ('scheduled', 'in_progress') \
                        AND o.scheduled_start < $5::timestamptz AND o.scheduled_end > $4::timestamptz) AS busy \
                     FROM {TECHNICIANS} t \
                     JOIN sefir_fs_technician_skills k ON k.technician_id = t.id AND k.service_id = $1::uuid \
                     WHERE t.active"
                ),
                vec![
                    row.service_id.to_string().into(),
                    format_instant(day_start).into(),
                    format_instant(day_end).into(),
                    format_instant(window_start).into(),
                    format_instant(window_end).into(),
                ],
            ))
            .await?;
        let speed = self.config().assumed_speed_kmh;
        let mut suggestions = Vec::with_capacity(rows.len());
        for tech in &rows {
            let base = match (
                get::<Option<f64>>(tech, "base_lat")?,
                get::<Option<f64>>(tech, "base_lng")?,
            ) {
                (Some(lat), Some(lng)) => GeoPoint::new(lat, lng).ok(),
                _ => None,
            };
            let distance = match (base, row.site) {
                (Some(base), Some(site)) => Some(base.distance_m(site)),
                _ => None,
            };
            let count: i32 = get(tech, "rating_count")?;
            let jobs: i64 = get(tech, "jobs")?;
            suggestions.push(Suggestion {
                technician: TechnicianBrief {
                    id: parse_uuid(&get::<String>(tech, "id")?, "technician id")?,
                    name: get(tech, "name")?,
                    rating_avg: rating_avg(get(tech, "rating_sum")?, i64::from(count)),
                    rating_count: unsigned(count, "rating count")?,
                },
                distance_m: distance.map(whole_metres),
                travel_minutes: distance.map(|metres| travel_minutes(metres, speed)),
                jobs_that_day: u32::try_from(jobs).unwrap_or(u32::MAX),
                free_in_window: window.map(|_| !get::<bool>(tech, "busy").unwrap_or(true)),
            });
        }
        rank(&mut suggestions);
        suggestions.truncate(MAX_SUGGESTIONS);
        Ok(suggestions)
    }

    /// Records that the technician has set off.
    ///
    /// # Errors
    ///
    /// Returns a conflict unless the technician is booked on this order and has
    /// not already set off.
    pub async fn start_travel(
        &self,
        order_id: Uuid,
        technician_id: Uuid,
    ) -> Result<WorkOrder, FieldServiceError> {
        let viewer = Viewer::Technician(technician_id);
        let tx = self.db().begin().await?;
        let row = crate::orders::load_visible(&tx, order_id, &viewer, true).await?;
        if row.status != WorkOrderStatus::Scheduled {
            return Err(FieldServiceError::conflict(
                "not_scheduled",
                "Only a scheduled job can start travelling.",
            ));
        }
        if row.en_route_at.is_some() {
            return Err(FieldServiceError::conflict(
                "already_en_route",
                "You are already on the way.",
            ));
        }
        tx.execute(st(
            &format!("UPDATE {ORDERS} SET en_route_at = NOW() WHERE id = $1::uuid"),
            vec![order_id.to_string().into()],
        ))
        .await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &viewer).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Starts work on site. Location sharing for the job ends here.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::InvalidTransition`] unless the job is scheduled.
    pub async fn start_work(
        &self,
        order_id: Uuid,
        technician_id: Uuid,
    ) -> Result<WorkOrder, FieldServiceError> {
        let viewer = Viewer::Technician(technician_id);
        let tx = self.db().begin().await?;
        let row = crate::orders::load_visible(&tx, order_id, &viewer, true).await?;
        row.status.transition(WorkOrderStatus::InProgress)?;
        tx.execute(st(
            &format!(
                "UPDATE {ORDERS} SET status = 'in_progress', started_at = NOW() WHERE id = $1::uuid"
            ),
            vec![order_id.to_string().into()],
        ))
        .await?;
        clear_grants(&tx, order_id).await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &viewer).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }

    /// Finishes the job and starts the warranty period.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::InvalidTransition`] unless the job is in progress.
    pub async fn complete_work(
        &self,
        order_id: Uuid,
        technician_id: Uuid,
        input: CompleteRequest,
    ) -> Result<WorkOrder, FieldServiceError> {
        input.check()?;
        let viewer = Viewer::Technician(technician_id);
        let tx = self.db().begin().await?;
        let row = crate::orders::load_visible(&tx, order_id, &viewer, true).await?;
        row.status.transition(WorkOrderStatus::Completed)?;
        tx.execute(st(
            &format!(
                "UPDATE {ORDERS} SET status = 'completed', completed_at = NOW(), completion_summary = $2, \
                 warranty_until = CASE WHEN warranty_days > 0 \
                   THEN NOW() + (warranty_days * 86400)::float8 * INTERVAL '1 second' END \
                 WHERE id = $1::uuid"
            ),
            vec![order_id.to_string().into(), input.summary.trim().to_owned().into()],
        ))
        .await?;
        let row = load_order_row(&tx, order_id, false)
            .await?
            .ok_or(FieldServiceError::Corrupt("work order vanished"))?;
        let order = render_order(&tx, row, &viewer).await?;
        tx.commit().await.map_err(FieldServiceError::from)?;
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> OffsetDateTime {
        parse_instant(text).unwrap()
    }

    fn brief(name: &str, rating: f64) -> TechnicianBrief {
        TechnicianBrief {
            id: Uuid::new_v4(),
            name: name.into(),
            rating_avg: rating,
            rating_count: 1,
        }
    }

    fn suggestion(
        name: &str,
        distance: Option<u32>,
        free: Option<bool>,
        rating: f64,
        jobs: u32,
    ) -> Suggestion {
        Suggestion {
            technician: brief(name, rating),
            distance_m: distance,
            travel_minutes: None,
            jobs_that_day: jobs,
            free_in_window: free,
        }
    }

    #[test]
    fn windows_must_be_ordered_short_and_not_in_the_past() {
        let current = at("2026-12-24T10:00:00Z");
        assert!(check_window("2026-12-24T11:00:00Z", "2026-12-24T13:00:00Z", current).is_ok());
        assert!(
            check_window("2026-12-24T09:56:00Z", "2026-12-24T11:00:00Z", current).is_ok(),
            "within the grace period"
        );
        for (start, end) in [
            ("2026-12-24T09:50:00Z", "2026-12-24T11:00:00Z"),
            ("2026-12-24T11:00:00Z", "2026-12-24T11:00:00Z"),
            ("2026-12-24T12:00:00Z", "2026-12-24T11:00:00Z"),
            ("2026-12-24T11:00:00Z", "2026-12-25T00:00:01Z"),
            ("soon", "2026-12-24T11:00:00Z"),
            ("2026-12-24T11:00:00Z", "later"),
        ] {
            assert!(check_window(start, end, current).is_err(), "{start} {end}");
        }
        assert!(
            check_window("2026-12-24T11:00:00Z", "2026-12-24T23:00:00Z", current).is_ok(),
            "exactly 12 hours"
        );
    }

    #[test]
    fn windows_in_other_offsets_are_normalized() {
        let current = at("2026-12-24T10:00:00Z");
        let (start, end) = check_window(
            "2026-12-24T14:00:00+03:00",
            "2026-12-24T16:00:00+03:00",
            current,
        )
        .unwrap();
        assert_eq!(format_instant(start), "2026-12-24T11:00:00Z");
        assert_eq!(format_instant(end), "2026-12-24T13:00:00Z");
    }

    #[test]
    fn free_technicians_rank_before_nearer_busy_ones() {
        let mut list = vec![
            suggestion("busy-near", Some(100), Some(false), 5.0, 0),
            suggestion("free-far", Some(9_000), Some(true), 3.0, 0),
            suggestion("free-near", Some(500), Some(true), 3.0, 0),
            suggestion("no-base", None, Some(true), 5.0, 0),
        ];
        rank(&mut list);
        let order: Vec<&str> = list.iter().map(|s| s.technician.name.as_str()).collect();
        assert_eq!(order, ["free-near", "free-far", "no-base", "busy-near"]);
    }

    #[test]
    fn ties_break_by_rating_then_load_then_name() {
        let mut list = vec![
            suggestion("b", Some(10), None, 4.0, 2),
            suggestion("a", Some(10), None, 4.0, 2),
            suggestion("c", Some(10), None, 4.0, 1),
            suggestion("d", Some(10), None, 4.9, 9),
        ];
        rank(&mut list);
        let order: Vec<&str> = list.iter().map(|s| s.technician.name.as_str()).collect();
        assert_eq!(order, ["d", "c", "a", "b"]);
    }
}
