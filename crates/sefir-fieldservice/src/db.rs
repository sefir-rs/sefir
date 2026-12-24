//! Shared SQL helpers: statements, timestamps, row access, keyset pagination.

use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, QueryResult, Statement, TryGetable, Value};
use sefir::{ApiError, Cursor, PageQuery};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::FieldServiceError;
use sefir_commerce::models::Paged;

pub(crate) const SERVICES: &str = "sefir_fs_services";
pub(crate) const TECHNICIANS: &str = "sefir_fs_technicians";
pub(crate) const SKILLS: &str = "sefir_fs_technician_skills";
pub(crate) const POSITIONS: &str = "sefir_fs_positions";
pub(crate) const ORDERS: &str = "sefir_fs_work_orders";
pub(crate) const QUOTES: &str = "sefir_fs_quotes";
pub(crate) const QUOTE_LINES: &str = "sefir_fs_quote_lines";
pub(crate) const INVOICES: &str = "sefir_fs_invoices";
pub(crate) const INVOICE_LINES: &str = "sefir_fs_invoice_lines";
pub(crate) const PAYMENTS: &str = "sefir_fs_payments";
pub(crate) const EVENTS: &str = "sefir_fs_webhook_events";
pub(crate) const NOTES: &str = "sefir_fs_notes";
pub(crate) const GRANTS: &str = "sefir_fs_location_grants";
pub(crate) const REVIEWS: &str = "sefir_fs_reviews";
pub(crate) const CLAIMS: &str = "sefir_fs_claims";

/// Latest sort-key timestamp accepted in a cursor (year 2100, in microseconds).
const MAX_CURSOR_MICROS: i64 = 4_102_444_800_000_000;

pub(crate) fn st(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

/// SQL for an RFC 3339 UTC string with microsecond precision (NULL stays NULL).
pub(crate) fn ts(column: &str) -> String {
    format!("to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

pub(crate) fn micros(column: &str) -> String {
    format!("(EXTRACT(EPOCH FROM {column}) * 1000000)::bigint")
}

pub(crate) fn get<T: TryGetable>(row: &QueryResult, column: &str) -> Result<T, FieldServiceError> {
    row.try_get("", column).map_err(FieldServiceError::from)
}

pub(crate) fn parse_uuid(text: &str, what: &'static str) -> Result<Uuid, FieldServiceError> {
    Uuid::parse_str(text).map_err(|_| FieldServiceError::Corrupt(what))
}

pub(crate) fn opt_uuid(
    text: Option<String>,
    what: &'static str,
) -> Result<Option<Uuid>, FieldServiceError> {
    text.map(|text| parse_uuid(&text, what)).transpose()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct KeyCursor {
    /// Sort key: creation time in microseconds since the Unix epoch.
    pub(crate) t: i64,
    pub(crate) id: Uuid,
}

pub(crate) fn decode_cursor(query: &PageQuery) -> Result<Option<KeyCursor>, FieldServiceError> {
    let Some(cursor) = query.decode_cursor::<KeyCursor>()? else {
        return Ok(None);
    };
    if !(0..=MAX_CURSOR_MICROS).contains(&cursor.t) {
        return Err(FieldServiceError::Api(ApiError::bad_request(
            "The cursor is not valid.",
        )));
    }
    Ok(Some(cursor))
}

pub(crate) fn cursor_clause(alias: &str, values: &mut Vec<Value>, cursor: &KeyCursor) -> String {
    values.push(Value::from(cursor.t));
    let time = values.len();
    values.push(Value::from(cursor.id.to_string()));
    let id = values.len();
    format!(
        " AND ({alias}.created_at, {alias}.id) < \
         ('epoch'::timestamptz + ${time}::float8 * INTERVAL '1 microsecond', ${id}::uuid)"
    )
}

pub(crate) fn finish_page<T>(
    mut items: Vec<(T, KeyCursor)>,
    limit: u32,
) -> Result<Paged<T>, FieldServiceError> {
    let limit = limit as usize;
    let has_more = items.len() > limit;
    items.truncate(limit);
    let next_cursor = if has_more {
        match items.last() {
            Some((_, key)) => Some(Cursor::encode(key)?),
            None => None,
        }
    } else {
        None
    };
    Ok(Paged {
        items: items.into_iter().map(|(item, _)| item).collect(),
        next_cursor,
    })
}

/// Serializes cart-like per-owner operations (one customer's requests).
pub(crate) async fn lock_owner<C: ConnectionTrait>(
    conn: &C,
    owner: &str,
) -> Result<(), FieldServiceError> {
    conn.query_one(st(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
        vec![owner.into()],
    ))
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_clause_numbers_parameters_after_existing_ones() {
        let mut values = vec![Value::from("owner")];
        let clause = cursor_clause(
            "w",
            &mut values,
            &KeyCursor {
                t: 1,
                id: Uuid::nil(),
            },
        );
        assert_eq!(values.len(), 3);
        assert!(clause.contains("$2::float8") && clause.contains("$3::uuid"));
    }

    #[test]
    fn cursors_outside_the_supported_range_are_rejected() {
        for t in [-1, MAX_CURSOR_MICROS + 1, i64::MAX, i64::MIN] {
            let encoded = Cursor::encode(&KeyCursor { t, id: Uuid::nil() }).unwrap();
            let query = PageQuery {
                limit: None,
                cursor: Some(encoded),
            };
            assert!(decode_cursor(&query).is_err(), "{t}");
        }
        let encoded = Cursor::encode(&KeyCursor {
            t: 5,
            id: Uuid::nil(),
        })
        .unwrap();
        let ok = PageQuery {
            limit: None,
            cursor: Some(encoded),
        };
        assert_eq!(decode_cursor(&ok).unwrap().unwrap().t, 5);
        let garbage = PageQuery {
            limit: None,
            cursor: Some("nope".to_owned()),
        };
        assert!(decode_cursor(&garbage).is_err());
    }

    #[test]
    fn pages_expose_a_cursor_only_when_more_exist() {
        let key = |n: i64| KeyCursor {
            t: n,
            id: Uuid::nil(),
        };
        let more = finish_page(vec![(1, key(1)), (2, key(2)), (3, key(3))], 2).unwrap();
        assert_eq!(more.items, vec![1, 2]);
        assert!(more.next_cursor.is_some());
        let last = finish_page(vec![(1, key(1)), (2, key(2))], 2).unwrap();
        assert!(last.next_cursor.is_none() && last.items.len() == 2);
    }
}
