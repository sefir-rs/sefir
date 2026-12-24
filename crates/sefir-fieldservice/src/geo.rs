//! Coordinates and distances.
//!
//! Distances are great-circle (straight line) estimates. They suit dispatch
//! ranking and ETA hints, not turn-by-turn routing.

use std::fmt;

use sefir::ValidationErrors;
use sefir::prelude::{Schema, Validate};
use sefir::serde_json::{Value, json};
use serde::{Deserialize, Deserializer, Serialize};

/// Mean Earth radius in metres (IUGG).
const EARTH_RADIUS_M: f64 = 6_371_008.8;

/// A coordinate that is not a finite latitude in `[-90, 90]` and longitude in
/// `[-180, 180]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCoordinate;

impl fmt::Display for InvalidCoordinate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("latitude must be within -90..=90 and longitude within -180..=180")
    }
}

impl std::error::Error for InvalidCoordinate {}

/// A validated WGS 84 coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct GeoPoint {
    lat: f64,
    lng: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPoint {
    lat: f64,
    lng: f64,
}

impl<'de> Deserialize<'de> for GeoPoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawPoint::deserialize(deserializer)?;
        GeoPoint::new(raw.lat, raw.lng).map_err(serde::de::Error::custom)
    }
}

impl GeoPoint {
    /// Creates a point.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidCoordinate`] for NaN, infinite, or out-of-range values.
    pub fn new(lat: f64, lng: f64) -> Result<Self, InvalidCoordinate> {
        let valid = lat.is_finite()
            && lng.is_finite()
            && (-90.0..=90.0).contains(&lat)
            && (-180.0..=180.0).contains(&lng);
        if valid {
            Ok(Self { lat, lng })
        } else {
            Err(InvalidCoordinate)
        }
    }

    /// Latitude in degrees.
    #[must_use]
    pub const fn lat(self) -> f64 {
        self.lat
    }

    /// Longitude in degrees.
    #[must_use]
    pub const fn lng(self) -> f64 {
        self.lng
    }

    /// Great-circle distance to `other` in metres (haversine).
    #[must_use]
    pub fn distance_m(self, other: GeoPoint) -> f64 {
        let (lat1, lat2) = (self.lat.to_radians(), other.lat.to_radians());
        let d_lat = lat2 - lat1;
        let d_lng = (other.lng - self.lng).to_radians();
        let a = (d_lat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (d_lng / 2.0).sin().powi(2);
        2.0 * EARTH_RADIUS_M * a.sqrt().min(1.0).asin()
    }
}

impl Schema for GeoPoint {
    fn schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "lat": { "type": "number", "minimum": -90, "maximum": 90 },
                "lng": { "type": "number", "minimum": -180, "maximum": 180 },
            },
            "required": ["lat", "lng"],
            "additionalProperties": false,
        })
    }
}

impl Validate for GeoPoint {
    fn validate(&self, _path: &str, _errors: &mut ValidationErrors) {}
}

/// Rounds a distance to whole metres for responses.
#[must_use]
pub fn whole_metres(distance_m: f64) -> u32 {
    if !distance_m.is_finite() || distance_m < 0.0 {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        distance_m.round().min(f64::from(u32::MAX)) as u32
    }
}

/// Estimated driving time in whole minutes (rounded up) at `speed_kmh`.
///
/// Returns `0` for a zero distance and treats a zero speed as 1 km/h so the
/// result stays finite.
#[must_use]
pub fn travel_minutes(distance_m: f64, speed_kmh: u32) -> u32 {
    if !distance_m.is_finite() || distance_m <= 0.0 {
        return 0;
    }
    let speed = f64::from(speed_kmh.max(1));
    let minutes = distance_m / 1000.0 / speed * 60.0;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        minutes.ceil().min(f64::from(u32::MAX)) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(lat: f64, lng: f64) -> GeoPoint {
        GeoPoint::new(lat, lng).unwrap()
    }

    #[test]
    fn coordinates_are_range_checked() {
        assert!(GeoPoint::new(90.0, 180.0).is_ok());
        assert!(GeoPoint::new(-90.0, -180.0).is_ok());
        for (lat, lng) in [
            (90.1, 0.0),
            (-90.1, 0.0),
            (0.0, 180.1),
            (0.0, -180.1),
            (f64::NAN, 0.0),
            (0.0, f64::INFINITY),
            (f64::NEG_INFINITY, 0.0),
        ] {
            assert!(GeoPoint::new(lat, lng).is_err(), "{lat},{lng}");
        }
    }

    #[test]
    fn known_distances_are_close() {
        let istanbul = point(41.0082, 28.9784);
        let ankara = point(39.9334, 32.8597);
        let km = istanbul.distance_m(ankara) / 1000.0;
        assert!((345.0..354.0).contains(&km), "{km}");
        assert!(istanbul.distance_m(istanbul) < 0.001);
        let half_world = point(0.0, 0.0).distance_m(point(0.0, 180.0)) / 1000.0;
        assert!((20_000.0..20_030.0).contains(&half_world), "{half_world}");
    }

    #[test]
    fn distance_is_symmetric_and_handles_the_antimeridian() {
        let a = point(10.0, 179.9);
        let b = point(10.0, -179.9);
        assert!((a.distance_m(b) - b.distance_m(a)).abs() < 1e-6);
        assert!(
            a.distance_m(b) < 25_000.0,
            "wraps around, not across the globe"
        );
    }

    #[test]
    fn serde_validates_and_rejects_unknown_fields() {
        let ok: GeoPoint = serde_json::from_str(r#"{"lat":41.0,"lng":29.0}"#).unwrap();
        assert_eq!(ok.lat(), 41.0);
        for bad in [
            r#"{"lat":91,"lng":0}"#,
            r#"{"lat":0,"lng":181}"#,
            r#"{"lat":0}"#,
            r#"{"lat":0,"lng":0,"alt":1}"#,
            r#"{"lat":"x","lng":0}"#,
        ] {
            assert!(serde_json::from_str::<GeoPoint>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn travel_time_rounds_up_and_is_finite() {
        assert_eq!(travel_minutes(0.0, 30), 0);
        assert_eq!(travel_minutes(-5.0, 30), 0);
        assert_eq!(travel_minutes(f64::NAN, 30), 0);
        assert_eq!(travel_minutes(15_000.0, 30), 30);
        assert_eq!(travel_minutes(15_001.0, 30), 31);
        assert_eq!(travel_minutes(1_000.0, 60), 1);
        assert_eq!(
            travel_minutes(60_000.0, 0),
            3_600,
            "zero speed is treated as 1 km/h"
        );
    }

    #[test]
    fn whole_metres_clamps() {
        assert_eq!(whole_metres(12.4), 12);
        assert_eq!(whole_metres(12.5), 13);
        assert_eq!(whole_metres(-1.0), 0);
        assert_eq!(whole_metres(f64::NAN), 0);
        assert_eq!(whole_metres(1e30), u32::MAX);
    }
}
