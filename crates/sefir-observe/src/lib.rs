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

pub use health::{CheckOutcome, HealthCheck, HealthRegistry, HealthReport, liveness, readiness};
pub use metrics::{Metrics, middleware, prometheus_response};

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
        }
    }

    /// Sets the metrics path.
    ///
    /// # Panics
    ///
    /// Panics if `path` is empty, `/`, or does not start with `/`.
    #[must_use]
    pub fn metrics_path(mut self, path: impl Into<String>) -> Self {
        self.metrics_path = Some(validate_path(path.into()));
        self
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
        self.liveness_path = Some(validate_path(path.into()));
        self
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
        self.readiness_path = Some(validate_path(path.into()));
        self
    }

    /// Disables the readiness endpoint.
    #[must_use]
    pub fn disable_readiness(mut self) -> Self {
        self.readiness_path = None;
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

fn validate_path(path: String) -> String {
    assert!(
        path.starts_with('/') && path.len() > 1,
        "observe endpoint paths must start with `/` and not be `/`"
    );
    path
}
