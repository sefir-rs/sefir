//! Redacted and zeroized secret values.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

/// A value that is redacted in formatting and serialization and zeroized on
/// drop.
///
/// `Secret<T>` is intended for passwords, API keys, signing keys, and similar
/// configuration or session values. Access to the inner value requires an
/// explicit [`Secret::expose_secret`] call, which makes accidental leaks in
/// logs, error messages, or debug dumps harder.
///
/// - `Debug` and `Display` print `[REDACTED]` (never the inner value).
/// - `Serialize` emits the string `"[REDACTED]"`; it does not serialize the
///   secret. Code that must send the real value over the wire (for example an
///   API endpoint that returns a newly issued key once) must call
///   `expose_secret()` explicitly and serialize that.
/// - `Deserialize` accepts a value and wraps it, so configuration files and
///   environment loaders can construct secrets directly.
/// - The inner value is zeroized when the secret is dropped (via
///   [`zeroize::Zeroizing`]).
///
/// # Examples
///
/// ```
/// use sefir_core::Secret;
///
/// let secret = Secret::new("correct horse battery staple".to_owned());
/// assert_eq!(format!("{secret:?}"), "Secret([REDACTED])");
/// assert_eq!(format!("{secret}"), "[REDACTED]");
/// assert_eq!(serde_json::to_string(&secret).unwrap(), "\"[REDACTED]\"");
/// assert_eq!(secret.expose_secret(), "correct horse battery staple");
/// ```
pub struct Secret<T: Zeroize> {
    inner: Zeroizing<T>,
}

impl<T: Zeroize> Secret<T> {
    /// Wraps a value so it is redacted and zeroized on drop.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self {
            inner: Zeroizing::new(value),
        }
    }

    /// Returns a reference to the real secret value.
    ///
    /// Call this only at the point of use, and never pass the result to logs,
    /// error messages, or debug formatting.
    #[must_use]
    pub fn expose_secret(&self) -> &T {
        &self.inner
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<T: Zeroize + PartialEq> PartialEq for Secret<T> {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time comparison is not attempted here; callers comparing
        // authentication secrets should use a constant-time primitive.
        self.expose_secret() == other.expose_secret()
    }
}

impl<T: Zeroize + Eq> Eq for Secret<T> {}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T: Zeroize> Serialize for Secret<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("[REDACTED]")
    }
}

impl<'de, T: Zeroize + Deserialize<'de>> Deserialize<'de> for Secret<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = T::deserialize(deserializer).map_err(de::Error::custom)?;
        Ok(Self::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct Config {
        api_key: Secret<String>,
        public_url: String,
    }

    #[test]
    fn debug_display_and_serialize_never_contain_the_secret() {
        let secret = Secret::new("super-secret-value".to_owned());
        assert_eq!(format!("{secret:?}"), "Secret([REDACTED])");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        let serialized = serde_json::to_string(&secret).expect("secret serializes as redacted");
        assert_eq!(serialized, "\"[REDACTED]\"");
        assert!(!serialized.contains("super-secret-value"));

        let config = Config {
            api_key: Secret::new("sk_live_should_not_leak".to_owned()),
            public_url: "https://api.example.com".to_owned(),
        };
        let dump = format!("{config:?}");
        assert!(!dump.contains("sk_live_should_not_leak"));
        let json = serde_json::to_string(&config).expect("config serializes");
        assert!(!json.contains("sk_live_should_not_leak"));
        assert!(json.contains("\"[REDACTED]\""));
        assert!(json.contains("https://api.example.com"));
    }

    #[test]
    fn deserialize_and_expose_round_trip_the_real_value() {
        let config: Config = serde_json::from_str(
            r#"{"api_key":"sk_live_real","public_url":"https://api.example.com"}"#,
        )
        .expect("config deserializes");
        assert_eq!(config.api_key.expose_secret(), "sk_live_real");
        assert_eq!(config.api_key.clone(), config.api_key);
    }
}
