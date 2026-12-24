//! Mapping between database rows and API types.

use sefir::sea_orm::QueryResult;
use sefir_commerce::money::{Currency, Money};
use sefir_commerce::pricing::TaxRate;
use uuid::Uuid;

use crate::db::{KeyCursor, get, micros, opt_uuid, parse_uuid, ts};
use crate::error::FieldServiceError;
use crate::geo::GeoPoint;
use crate::models::{ServiceItem, Technician, TechnicianBrief};
use crate::status::{Priority, WorkOrderStatus};

pub(crate) fn parse_currency(code: &str) -> Result<Currency, FieldServiceError> {
    Currency::from_code(code).ok_or(FieldServiceError::Corrupt("currency code"))
}

pub(crate) fn rate_from(bps: i32) -> Result<TaxRate, FieldServiceError> {
    let bps = u32::try_from(bps).map_err(|_| FieldServiceError::Corrupt("tax rate"))?;
    Ok(TaxRate::from_bps(bps)?)
}

pub(crate) fn unsigned(value: i32, what: &'static str) -> Result<u32, FieldServiceError> {
    u32::try_from(value).map_err(|_| FieldServiceError::Corrupt(what))
}

/// Average rating rounded to two decimals; `0.0` when nothing was rated.
pub(crate) fn rating_avg(sum: i64, count: i64) -> f64 {
    if count <= 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let average = sum as f64 / count as f64;
    (average * 100.0).round() / 100.0
}

fn point(lat: Option<f64>, lng: Option<f64>) -> Result<Option<GeoPoint>, FieldServiceError> {
    match (lat, lng) {
        (Some(lat), Some(lng)) => GeoPoint::new(lat, lng)
            .map(Some)
            .map_err(|_| FieldServiceError::Corrupt("stored coordinate")),
        (None, None) => Ok(None),
        _ => Err(FieldServiceError::Corrupt("half a coordinate")),
    }
}

// ----------------------------------------------------------------- services

pub(crate) fn service_columns(a: &str) -> String {
    format!(
        "{a}.id::text AS id, {a}.name AS name, {a}.description AS description, \
         {a}.price_minor AS price_minor, {a}.currency AS currency, {a}.tax_rate_bps AS tax_rate_bps, \
         {a}.duration_minutes AS duration_minutes, {a}.warranty_days AS warranty_days, \
         {a}.active AS active, {created} AS created_at, {micros} AS created_micros",
        created = ts(&format!("{a}.created_at")),
        micros = micros(&format!("{a}.created_at")),
    )
}

pub(crate) fn service_from_row(
    row: &QueryResult,
) -> Result<(ServiceItem, KeyCursor), FieldServiceError> {
    let id = parse_uuid(&get::<String>(row, "id")?, "service id")?;
    let currency = parse_currency(&get::<String>(row, "currency")?)?;
    let item = ServiceItem {
        id,
        name: get(row, "name")?,
        description: get(row, "description")?,
        default_price: Money::new(get(row, "price_minor")?, currency),
        tax_rate: rate_from(get(row, "tax_rate_bps")?)?,
        duration_minutes: unsigned(get(row, "duration_minutes")?, "duration")?,
        warranty_days: unsigned(get(row, "warranty_days")?, "warranty days")?,
        active: get(row, "active")?,
        created_at: get(row, "created_at")?,
    };
    Ok((
        item,
        KeyCursor {
            t: get(row, "created_micros")?,
            id,
        },
    ))
}

// -------------------------------------------------------------- technicians

pub(crate) fn technician_columns(a: &str) -> String {
    format!(
        "{a}.id::text AS id, {a}.user_id AS user_id, {a}.name AS name, {a}.phone AS phone, \
         {a}.base_lat AS base_lat, {a}.base_lng AS base_lng, {a}.active AS active, \
         {a}.rating_sum AS rating_sum, {a}.rating_count AS rating_count, \
         {a}.location_mode AS location_mode, {created} AS created_at, {micros} AS created_micros, \
         COALESCE((SELECT string_agg(k.service_id::text, ',' ORDER BY k.service_id) \
                   FROM sefir_fs_technician_skills k WHERE k.technician_id = {a}.id), '') AS skills",
        created = ts(&format!("{a}.created_at")),
        micros = micros(&format!("{a}.created_at")),
    )
}

pub(crate) fn technician_from_row(
    row: &QueryResult,
) -> Result<(Technician, KeyCursor), FieldServiceError> {
    let id = parse_uuid(&get::<String>(row, "id")?, "technician id")?;
    let skills_text: String = get(row, "skills")?;
    let skills = skills_text
        .split(',')
        .filter(|part| !part.is_empty())
        .map(|part| parse_uuid(part, "skill id"))
        .collect::<Result<Vec<_>, _>>()?;
    let count: i32 = get(row, "rating_count")?;
    let technician = Technician {
        id,
        user_id: get(row, "user_id")?,
        name: get(row, "name")?,
        phone: get(row, "phone")?,
        base: point(get(row, "base_lat")?, get(row, "base_lng")?)?,
        skills,
        active: get(row, "active")?,
        rating_avg: rating_avg(get(row, "rating_sum")?, i64::from(count)),
        rating_count: unsigned(count, "rating count")?,
        created_at: get(row, "created_at")?,
    };
    Ok((
        technician,
        KeyCursor {
            t: get(row, "created_micros")?,
            id,
        },
    ))
}

// -------------------------------------------------------------- work orders

/// Joins every query that needs the order, its service and its technician.
pub(crate) const ORDER_FROM: &str = "FROM sefir_fs_work_orders w \
     JOIN sefir_fs_services s ON s.id = w.service_id \
     LEFT JOIN sefir_fs_technicians t ON t.id = w.technician_id";

pub(crate) fn order_columns() -> String {
    format!(
        "w.id::text AS id, w.number AS number, w.customer_id AS customer_id, \
         w.service_id::text AS service_id, s.name AS service_name, w.title AS title, \
         w.description AS description, w.priority AS priority, w.address AS address, \
         w.site_lat AS site_lat, w.site_lng AS site_lng, w.contact_phone AS contact_phone, \
         w.status AS status, w.technician_id::text AS technician_id, t.name AS tech_name, \
         t.rating_sum AS tech_rating_sum, t.rating_count AS tech_rating_count, \
         {start} AS scheduled_start, {end} AS scheduled_end, {route} AS en_route_at, \
         {started} AS started_at, {completed} AS completed_at, {cancelled} AS cancelled_at, \
         w.cancel_reason AS cancel_reason, {warranty} AS warranty_until, \
         (w.warranty_until IS NOT NULL AND w.warranty_until > NOW()) AS in_warranty, \
         w.warranty_of::text AS warranty_of, w.completion_summary AS completion_summary, \
         {created} AS created_at, {micros} AS created_micros",
        start = ts("w.scheduled_start"),
        end = ts("w.scheduled_end"),
        route = ts("w.en_route_at"),
        started = ts("w.started_at"),
        completed = ts("w.completed_at"),
        cancelled = ts("w.cancelled_at"),
        warranty = ts("w.warranty_until"),
        created = ts("w.created_at"),
        micros = micros("w.created_at"),
    )
}

/// One work order row with everything needed to render it for any viewer.
#[derive(Debug, Clone)]
pub(crate) struct OrderRow {
    pub id: Uuid,
    pub number: String,
    pub customer_id: String,
    pub service_id: Uuid,
    pub service_name: String,
    pub title: String,
    pub description: String,
    pub priority: Priority,
    pub address: String,
    pub site: Option<GeoPoint>,
    pub contact_phone: Option<String>,
    pub status: WorkOrderStatus,
    pub technician: Option<TechnicianBrief>,
    pub scheduled_start: Option<String>,
    pub scheduled_end: Option<String>,
    pub en_route_at: Option<String>,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub cancelled_at: Option<String>,
    pub cancel_reason: Option<String>,
    pub warranty_until: Option<String>,
    pub in_warranty: bool,
    pub warranty_of: Option<Uuid>,
    pub completion_summary: Option<String>,
    pub created_at: String,
    pub key: KeyCursor,
}

pub(crate) fn order_from_row(row: &QueryResult) -> Result<OrderRow, FieldServiceError> {
    let id = parse_uuid(&get::<String>(row, "id")?, "work order id")?;
    let status_text: String = get(row, "status")?;
    let priority_text: String = get(row, "priority")?;
    let technician = match opt_uuid(get(row, "technician_id")?, "technician id")? {
        Some(technician_id) => {
            let count: i32 = get::<Option<i32>>(row, "tech_rating_count")?.unwrap_or(0);
            Some(TechnicianBrief {
                id: technician_id,
                name: get::<Option<String>>(row, "tech_name")?.unwrap_or_default(),
                rating_avg: rating_avg(
                    get::<Option<i64>>(row, "tech_rating_sum")?.unwrap_or(0),
                    i64::from(count),
                ),
                rating_count: unsigned(count, "rating count")?,
            })
        }
        None => None,
    };
    Ok(OrderRow {
        id,
        number: get(row, "number")?,
        customer_id: get(row, "customer_id")?,
        service_id: parse_uuid(&get::<String>(row, "service_id")?, "service id")?,
        service_name: get(row, "service_name")?,
        title: get(row, "title")?,
        description: get(row, "description")?,
        priority: Priority::parse(&priority_text).ok_or(FieldServiceError::Corrupt("priority"))?,
        address: get(row, "address")?,
        site: point(get(row, "site_lat")?, get(row, "site_lng")?)?,
        contact_phone: get(row, "contact_phone")?,
        status: WorkOrderStatus::parse(&status_text)
            .ok_or(FieldServiceError::Corrupt("work order status"))?,
        technician,
        scheduled_start: get(row, "scheduled_start")?,
        scheduled_end: get(row, "scheduled_end")?,
        en_route_at: get(row, "en_route_at")?,
        started_at: get(row, "started_at")?,
        completed_at: get(row, "completed_at")?,
        cancelled_at: get(row, "cancelled_at")?,
        cancel_reason: get(row, "cancel_reason")?,
        warranty_until: get(row, "warranty_until")?,
        in_warranty: get(row, "in_warranty")?,
        warranty_of: opt_uuid(get(row, "warranty_of")?, "warranty order id")?,
        completion_summary: get(row, "completion_summary")?,
        created_at: get(row, "created_at")?,
        key: KeyCursor {
            t: get(row, "created_micros")?,
            id,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratings_average_to_two_decimals() {
        assert_eq!(rating_avg(0, 0), 0.0);
        assert_eq!(rating_avg(10, 0), 0.0);
        assert_eq!(rating_avg(14, 3), 4.67);
        assert_eq!(rating_avg(5, 1), 5.0);
        assert_eq!(rating_avg(-5, 1), -5.0);
    }

    #[test]
    fn coordinates_must_come_in_pairs() {
        assert!(point(Some(1.0), None).is_err());
        assert!(point(None, Some(1.0)).is_err());
        assert!(point(Some(91.0), Some(0.0)).is_err());
        assert_eq!(point(None, None).unwrap(), None);
        assert!(point(Some(41.0), Some(29.0)).unwrap().is_some());
    }

    #[test]
    fn order_columns_reference_every_joined_alias() {
        let sql = order_columns();
        for alias in ["w.", "s.", "t."] {
            assert!(sql.contains(alias), "{alias}");
        }
        assert!(ORDER_FROM.contains("LEFT JOIN sefir_fs_technicians"));
    }
}
