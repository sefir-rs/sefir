//! Fallible configuration validation errors.

use std::fmt;

use serde_json::Value;

/// Error returned by fallible configuration builders.
///
/// Builder methods ending in `try_` return this error instead of panicking when
/// configuration derived from the environment, files, or user input is
/// invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    /// Creates a configuration error with a human-readable message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the validation error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Explicit debug-only runtime switches that must be off in production.
///
/// Applications opt into these flags for local diagnosis; never enable them
/// for internet-facing deployments. Register with `App::debug_settings(...)`
/// so `App::production_issues()` can refuse them before serving.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DebugSettings {
    /// Echo raw internal error strings instead of sanitized `500` details.
    pub echo_internal_errors: bool,
    /// Log full request bodies (may contain credentials or personal data).
    pub log_request_bodies: bool,
    /// Return raw SQL/database errors to clients.
    pub expose_database_errors: bool,
    /// Allow plaintext HTTP transport assumptions in debug-only paths.
    pub allow_insecure_transport: bool,
}

impl DebugSettings {
    /// Creates settings with every debug flag disabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns production issues for every enabled debug switch.
    #[must_use]
    pub fn production_issues(&self) -> Vec<&'static str> {
        let mut issues = Vec::new();
        if self.echo_internal_errors {
            issues.push("debug setting echo_internal_errors is enabled; return sanitized errors in production");
        }
        if self.log_request_bodies {
            issues.push("debug setting log_request_bodies is enabled; request bodies may contain secrets in production");
        }
        if self.expose_database_errors {
            issues.push("debug setting expose_database_errors is enabled; sanitize database errors in production");
        }
        if self.allow_insecure_transport {
            issues.push("debug setting allow_insecure_transport is enabled; require HTTPS/TLS in production");
        }
        issues
    }
}

const REDACTED_KEY_FRAGMENTS: [&str; 8] = [
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
];

/// Recursively redacts values whose object key looks sensitive in a JSON
/// config dump.
///
/// Matching is case-insensitive and substring-based over
/// `secret`/`password`/`token`/`api_key`/`apikey`/`private_key`/
/// `authorization`. Matching object values become `"[REDACTED]"`; arrays and
/// nested objects are traversed. This is a safety net for diagnostics and
/// never replaces storing secrets in `Secret<T>`.
#[must_use]
pub fn redact_config_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut output = serde_json::Map::with_capacity(map.len());
            for (key, entry) in map {
                let lower = key.to_ascii_lowercase();
                if REDACTED_KEY_FRAGMENTS
                    .iter()
                    .any(|fragment| lower.contains(fragment))
                {
                    output.insert(key.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    output.insert(key.clone(), redact_config_json(entry));
                }
            }
            Value::Object(output)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_config_json).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn debug_settings_report_every_enabled_switch() {
        assert!(DebugSettings::new().production_issues().is_empty());
        let settings = DebugSettings {
            echo_internal_errors: true,
            log_request_bodies: true,
            expose_database_errors: true,
            allow_insecure_transport: true,
        };
        assert_eq!(settings.production_issues().len(), 4);
    }

    #[test]
    fn config_json_redaction_recurses_and_matches_sensitive_keys() {
        let config = json!({
            "host": "0.0.0.0",
            "database": {
                "url": "postgres://user:pass@db/app",
                "Password": "hunter2",
                "password_env": "DB_PASSWORD"
            },
            "auth": {
                "client_secret": "shh",
                "accessToken": "tok",
                "items": [{ "api_key": "sfk_123", "name": "public" }]
            },
            "retry": { "token_bucket_size": 5 },
            "list": [1, 2, 3]
        });
        let redacted = redact_config_json(&config);
        assert_eq!(redacted["host"], "0.0.0.0");
        assert_eq!(redacted["database"]["Password"], "[REDACTED]");
        assert_eq!(redacted["database"]["password_env"], "[REDACTED]");
        assert_eq!(redacted["database"]["url"], "postgres://user:pass@db/app");
        assert_eq!(redacted["auth"]["client_secret"], "[REDACTED]");
        assert_eq!(redacted["auth"]["accessToken"], "[REDACTED]");
        assert_eq!(redacted["auth"]["items"][0]["api_key"], "[REDACTED]");
        assert_eq!(redacted["auth"]["items"][0]["name"], "public");
        assert_eq!(redacted["retry"]["token_bucket_size"], "[REDACTED]");
        assert_eq!(redacted["list"], json!([1, 2, 3]));
    }
}
