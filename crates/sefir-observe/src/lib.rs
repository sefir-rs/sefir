//! Observability helpers for Sefir: Prometheus metrics plus liveness and
//! readiness endpoints.
//!
//! Enable the facade's `observe` feature and call `App::observe(...)` to mount
//! `/metrics`, `/healthz`, and `/readyz` in one step, or use the types directly
//! with a custom Axum router.
//!
//! ```
//! use sefir_observe::{HealthRegistry, ObserveConfig};
//!
//! let config = ObserveConfig::new()
//!     .health_check("database", || async { Ok(()) });
//! assert_eq!(config.metrics_path.as_deref(), Some("/metrics"));
//! assert_eq!(config.health.check_names(), vec!["database"]);
//! ```

#![doc(html_root_url = "https://docs.rs/sefir-observe/0.1.0")]

mod health;
mod metrics;
#[cfg(feature = "otel")]
pub mod otel;

use sefir_core::ConfigError;

pub use health::{
    CheckOutcome, HealthCheck, HealthRegistry, HealthReport, liveness, readiness,
    readiness_detailed,
};
pub use metrics::{Metrics, middleware, prometheus_response};
#[cfg(feature = "otel")]
pub use otel::{
    OtelConfig, OtelError, OtelExportReport, OtelExporter, OtelTraceBuffer, TraceContext,
    export_once, otel_trace_middleware,
};

/// Configuration for the optional observability endpoints mounted by the
/// facade's `App::observe`.
#[derive(Debug, Clone)]
pub struct ObserveConfig {
    /// Path for the Prometheus metrics endpoint, or `None` to disable it.
    pub metrics_path: Option<String>,
    /// Path for the liveness endpoint, or `None` to disable it.
    pub liveness_path: Option<String>,
    /// Path for the readiness endpoint, or `None` to disable it.
    pub readiness_path: Option<String>,
    /// Readiness checks evaluated by the readiness endpoint.
    pub health: HealthRegistry,
    /// Include raw readiness check failure details in `/readyz` responses.
    /// Defaults to `false`; details are always logged server-side. Only enable
    /// this for trusted/internal monitoring callers.
    pub expose_check_details: bool,
    /// Optional OTLP/HTTP JSON exporter and W3C trace propagation config.
    /// `None` disables OpenTelemetry export. Requires the `otel` feature.
    #[cfg(feature = "otel")]
    pub otel: Option<OtelConfig>,
}

impl Default for ObserveConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ObserveConfig {
    /// Creates a configuration with `/metrics`, `/healthz`, and `/readyz`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            metrics_path: Some("/metrics".to_owned()),
            liveness_path: Some("/healthz".to_owned()),
            readiness_path: Some("/readyz".to_owned()),
            health: HealthRegistry::new(),
            expose_check_details: false,
            #[cfg(feature = "otel")]
            otel: None,
        }
    }

    /// Enables or disables raw readiness-check failure details in responses.
    ///
    /// Details stay omitted by default and are always logged server-side; only
    /// enable this when `/readyz` is reachable solely by trusted monitoring.
    #[must_use]
    pub fn expose_check_details(mut self, expose: bool) -> Self {
        self.expose_check_details = expose;
        self
    }

    /// Returns production configuration problems for observability settings.
    ///
    /// Flags `expose_check_details` (raw readiness dependency errors are
    /// intended only for trusted internal monitoring) and non-HTTPS OTLP
    /// endpoints when the `otel` feature is enabled.
    #[must_use]
    pub fn production_issues(&self) -> Vec<&'static str> {
        let mut issues = Vec::new();
        if self.expose_check_details {
            issues.push(
                "readiness check details are exposed; set ObserveConfig::expose_check_details(false) in production",
            );
        }
        #[cfg(feature = "otel")]
        if let Some(otel) = &self.otel
            && let Ok(url) = reqwest::Url::parse(otel.endpoint.trim())
            && url.scheme() != "https"
        {
            issues.push(
                "OTEL exporter endpoint is not HTTPS; use a TLS collector endpoint or a secured private transport in production",
            );
        }
        issues
    }

    /// Sets the metrics path.
    ///
    /// # Panics
    ///
    /// Panics if `path` is empty, `/`, or does not start with `/`.
    #[must_use]
    pub fn metrics_path(mut self, path: impl Into<String>) -> Self {
        self.metrics_path =
            Some(validate_path(path.into()).unwrap_or_else(|error| panic!("{error}")));
        self
    }

    /// Fallible variant of [`ObserveConfig::metrics_path`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `path` is empty, `/`, or does not start with
    /// `/`.
    pub fn try_metrics_path(mut self, path: impl Into<String>) -> Result<Self, ConfigError> {
        self.metrics_path = Some(validate_path(path.into())?);
        Ok(self)
    }

    /// Disables the metrics endpoint.
    #[must_use]
    pub fn disable_metrics(mut self) -> Self {
        self.metrics_path = None;
        self
    }

    /// Sets the liveness path.
    ///
    /// # Panics
    ///
    /// Panics if `path` is empty, `/`, or does not start with `/`.
    #[must_use]
    pub fn liveness_path(mut self, path: impl Into<String>) -> Self {
        self.liveness_path =
            Some(validate_path(path.into()).unwrap_or_else(|error| panic!("{error}")));
        self
    }

    /// Fallible variant of [`ObserveConfig::liveness_path`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `path` is empty, `/`, or does not start with
    /// `/`.
    pub fn try_liveness_path(mut self, path: impl Into<String>) -> Result<Self, ConfigError> {
        self.liveness_path = Some(validate_path(path.into())?);
        Ok(self)
    }

    /// Disables the liveness endpoint.
    #[must_use]
    pub fn disable_liveness(mut self) -> Self {
        self.liveness_path = None;
        self
    }

    /// Sets the readiness path.
    ///
    /// # Panics
    ///
    /// Panics if `path` is empty, `/`, or does not start with `/`.
    #[must_use]
    pub fn readiness_path(mut self, path: impl Into<String>) -> Self {
        self.readiness_path =
            Some(validate_path(path.into()).unwrap_or_else(|error| panic!("{error}")));
        self
    }

    /// Fallible variant of [`ObserveConfig::readiness_path`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `path` is empty, `/`, or does not start with
    /// `/`.
    pub fn try_readiness_path(mut self, path: impl Into<String>) -> Result<Self, ConfigError> {
        self.readiness_path = Some(validate_path(path.into())?);
        Ok(self)
    }

    /// Disables the readiness endpoint.
    #[must_use]
    pub fn disable_readiness(mut self) -> Self {
        self.readiness_path = None;
        self
    }

    /// Enables periodic OTLP/HTTP JSON metric/trace export and W3C trace
    /// context propagation using `config`.
    ///
    /// The exporter task is started when the app router is finalized; invalid
    /// config is logged and ignored by the router (validate before calling
    /// [`ObserveConfig::try_otel`] for startup errors).
    #[cfg(feature = "otel")]
    #[must_use]
    pub fn otel(mut self, config: OtelConfig) -> Self {
        self.otel = Some(config);
        self
    }

    /// Fallible variant of [`ObserveConfig::otel`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the OTLP config is invalid.
    #[cfg(feature = "otel")]
    pub fn try_otel(mut self, config: OtelConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        self.otel = Some(config);
        Ok(self)
    }

    /// Disables OpenTelemetry export.
    #[cfg(feature = "otel")]
    #[must_use]
    pub fn disable_otel(mut self) -> Self {
        self.otel = None;
        self
    }

    /// Registers an async readiness check.
    #[must_use]
    pub fn health_check<F, Fut>(mut self, name: impl Into<String>, check: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
    {
        self.health = self.health.with_check_fn(name, check);
        self
    }
}

fn validate_path(path: String) -> Result<String, ConfigError> {
    if !path.starts_with('/') || path.len() <= 1 {
        return Err(ConfigError::new(
            "observe endpoint paths must start with `/` and not be `/`",
        ));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallible_path_builders_reject_invalid_paths() {
        assert!(ObserveConfig::new().try_metrics_path("metrics").is_err());
        assert!(ObserveConfig::new().try_liveness_path("/").is_err());
        assert!(ObserveConfig::new().try_readiness_path("").is_err());
        let config = ObserveConfig::new()
            .try_metrics_path("/m")
            .and_then(|config| config.try_liveness_path("/live"))
            .and_then(|config| config.try_readiness_path("/ready"));
        assert!(config.is_ok());
        assert!(!ObserveConfig::new().expose_check_details);
    }
}
