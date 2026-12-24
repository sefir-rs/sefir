//! Time parsing and formatting.
//!
//! The API speaks RFC 3339. Everything is normalized to UTC before it reaches
//! the database, and calendar days are interpreted in the shop's configured
//! UTC offset.

use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, UtcOffset};

/// The longest accepted timestamp text.
const MAX_TIMESTAMP_LEN: usize = 40;

/// Parses an RFC 3339 timestamp and converts it to UTC.
pub(crate) fn parse_instant(text: &str) -> Option<OffsetDateTime> {
    if text.len() > MAX_TIMESTAMP_LEN {
        return None;
    }
    OffsetDateTime::parse(text, &Rfc3339)
        .ok()
        .map(|instant| instant.to_offset(UtcOffset::UTC))
}

/// Formats an instant as RFC 3339 in UTC.
pub(crate) fn format_instant(instant: OffsetDateTime) -> String {
    instant
        .to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// The current time in UTC.
pub(crate) fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Parses `YYYY-MM-DD` and returns the start and end of that day in the given
/// offset, as UTC instants.
pub(crate) fn day_bounds(
    text: &str,
    offset_minutes: i32,
) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let bytes = text.as_bytes();
    let shape_ok = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit());
    if !shape_ok {
        return None;
    }
    let year: i32 = text[0..4].parse().ok()?;
    let month: u8 = text[5..7].parse().ok()?;
    let day: u8 = text[8..10].parse().ok()?;
    let date = Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()?;
    let offset = UtcOffset::from_whole_seconds(offset_minutes.checked_mul(60)?).ok()?;
    let start = date.midnight().assume_offset(offset);
    let end = start.checked_add(time::Duration::days(1))?;
    Some((
        start.to_offset(UtcOffset::UTC),
        end.to_offset(UtcOffset::UTC),
    ))
}

/// The calendar day (in the given offset) that contains `instant`, as UTC bounds.
pub(crate) fn day_containing(
    instant: OffsetDateTime,
    offset_minutes: i32,
) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let offset = UtcOffset::from_whole_seconds(offset_minutes.checked_mul(60)?).ok()?;
    let local = instant.to_offset(offset);
    let start = local.date().midnight().assume_offset(offset);
    let end = start.checked_add(time::Duration::days(1))?;
    Some((
        start.to_offset(UtcOffset::UTC),
        end.to_offset(UtcOffset::UTC),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instants_are_normalized_to_utc() {
        let a = parse_instant("2026-12-24T12:00:00+03:00").unwrap();
        assert_eq!(format_instant(a), "2026-12-24T09:00:00Z");
        assert_eq!(parse_instant("2026-12-24T09:00:00Z").unwrap(), a);
    }

    #[test]
    fn malformed_instants_are_rejected() {
        for bad in [
            "",
            "tomorrow",
            "2026-12-24",
            "2026-12-24 09:00:00",
            "2026-13-24T09:00:00Z",
            "2026-12-24T25:00:00Z",
            "2026-12-24T09:00:00",
            &"9".repeat(200),
        ] {
            assert!(parse_instant(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn day_bounds_follow_the_shop_offset() {
        let (start, end) = day_bounds("2026-12-24", 180).unwrap();
        assert_eq!(format_instant(start), "2026-12-23T21:00:00Z");
        assert_eq!(format_instant(end), "2026-12-24T21:00:00Z");
        let (utc_start, _) = day_bounds("2026-12-24", 0).unwrap();
        assert_eq!(format_instant(utc_start), "2026-12-24T00:00:00Z");
    }

    #[test]
    fn the_containing_day_follows_the_offset() {
        let instant = parse_instant("2026-12-24T22:30:00Z").unwrap();
        let (start, end) = day_containing(instant, 180).unwrap();
        assert_eq!(
            format_instant(start),
            "2026-12-24T21:00:00Z",
            "22:30Z is already the 25th at +03:00"
        );
        assert_eq!(format_instant(end), "2026-12-25T21:00:00Z");
        let (utc_start, _) = day_containing(instant, 0).unwrap();
        assert_eq!(format_instant(utc_start), "2026-12-24T00:00:00Z");
    }

    #[test]
    fn invalid_dates_are_rejected() {
        for bad in [
            "2026-02-30",
            "2026-13-01",
            "2026-1-01",
            "26-12-24",
            "2026/12/24",
            "2026-12-24T00:00",
            "",
            "abcd-ef-gh",
        ] {
            assert!(day_bounds(bad, 0).is_none(), "{bad:?}");
        }
        assert!(day_bounds("2026-12-24", i32::MAX).is_none());
    }
}
