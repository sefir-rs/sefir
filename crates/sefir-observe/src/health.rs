//! Liveness and readiness endpoints with pluggable checks.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use sefir_core::State;
use serde_json::{Value, json};

/// A readiness check run before reporting the service ready.
#[async_trait]
pub trait HealthCheck: Send + Sync {
    /// Returns `Ok(())` when the dependency is healthy, or an error message
    /// describing the problem.
    async fn check(&self) -> Result<(), String>;
}

struct FnCheck<F>(F);

#[async_trait]
impl<F, Fut> HealthCheck for FnCheck<F>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<(), String>> + Send,
{
    async fn check(&self) -> Result<(), String> {
        (self.0)().await
    }
}

/// Outcome of a single readiness check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    /// Registered check name.
    pub name: String,
    /// Whether the check passed.
    pub healthy: bool,
    /// Failure detail when unhealthy.
    pub detail: Option<String>,
}

/// Snapshot returned by [`HealthRegistry::check_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthReport {
    /// `true` when every registered check passed.
    pub healthy: bool,
    /// Individual check results in registration order.
    pub checks: Vec<CheckOutcome>,
}

impl HealthReport {
    /// Converts the report into the public JSON body returned by `/readyz`.
    ///
    /// Check failure details are omitted so internal dependency errors are not
    /// exposed to unauthenticated readiness callers. Use
    /// [`HealthReport::to_detailed_json`] only for trusted/internal callers.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let checks: serde_json::Map<String, Value> = self
            .checks
            .iter()
            .map(|outcome| {
                let value = if outcome.healthy {
                    json!({ "status": "ok" })
                } else {
                    json!({ "status": "unhealthy" })
                };
                (outcome.name.clone(), value)
            })
            .collect();
        json!({
            "status": if self.healthy { "ok" } else { "unhealthy" },
            "checks": checks,
        })
    }

    /// Converts the report into JSON including check failure details.
    ///
    /// Only use this for trusted/internal callers; the default `/readyz`
    /// handler omits details.
    #[must_use]
    pub fn to_detailed_json(&self) -> Value {
        let checks: serde_json::Map<String, Value> = self
            .checks
            .iter()
            .map(|outcome| {
                let value = if outcome.healthy {
                    json!({ "status": "ok" })
                } else {
                    json!({
                        "status": "unhealthy",
                        "detail": outcome.detail.as_deref().unwrap_or("check failed")
                    })
                };
                (outcome.name.clone(), value)
            })
            .collect();
        json!({
            "status": if self.healthy { "ok" } else { "unhealthy" },
            "checks": checks,
        })
    }
}

/// Collection of named readiness checks.
#[derive(Clone, Default)]
pub struct HealthRegistry {
    checks: Vec<(String, Arc<dyn HealthCheck>)>,
}

impl fmt::Debug for HealthRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthRegistry")
            .field("checks", &self.checks.len())
            .finish()
    }
}

impl HealthRegistry {
    /// Creates an empty registry. An empty registry is always ready.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a check implementation under `name`.
    #[must_use]
    pub fn with_check(mut self, name: impl Into<String>, check: Arc<dyn HealthCheck>) -> Self {
        self.checks.push((name.into(), check));
        self
    }

    /// Adds an async closure as a check.
    ///
    /// ```
    /// use std::time::Duration;
    /// use sefir_observe::HealthRegistry;
    ///
    /// let registry = HealthRegistry::new().with_check_fn("database", || async {
    ///     tokio::time::sleep(Duration::from_millis(1)).await;
    ///     Ok(())
    /// });
    /// assert_eq!(registry.check_names(), vec!["database"]);
    /// ```
    #[must_use]
    pub fn with_check_fn<F, Fut>(self, name: impl Into<String>, check: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        self.with_check(name, Arc::new(FnCheck(check)))
    }

    /// Returns the registered check names in order.
    #[must_use]
    pub fn check_names(&self) -> Vec<&str> {
        self.checks.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// Runs every registered check and aggregates the result.
    pub async fn check_all(&self) -> HealthReport {
        let mut checks = Vec::with_capacity(self.checks.len());
        let mut healthy = true;
        for (name, check) in &self.checks {
            match check.check().await {
                Ok(()) => checks.push(CheckOutcome {
                    name: name.clone(),
                    healthy: true,
                    detail: None,
                }),
                Err(detail) => {
                    tracing::error!(check = %name, detail = %detail, "readiness check failed");
                    healthy = false;
                    checks.push(CheckOutcome {
                        name: name.clone(),
                        healthy: false,
                        detail: Some(detail),
                    });
                }
            }
        }
        HealthReport { healthy, checks }
    }
}

/// Liveness handler: always returns `200 OK` while the process is running.
pub async fn liveness() -> Response {
    Json(json!({ "status": "ok" })).into_response()
}

/// Readiness handler: runs all checks in the `HealthRegistry` application
/// state and returns `200 OK` or `503 Service Unavailable` with a redacted
/// JSON body (status and per-check status only; check error details are logged
/// server-side and omitted).
pub async fn readiness(State(registry): State<HealthRegistry>) -> Response {
    let report = registry.check_all().await;
    let status = if report.healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(report.to_json())).into_response()
}

/// Readiness handler variant that includes check failure details.
///
/// Only mount this for trusted/internal monitoring callers; prefer
/// [`readiness`] for orchestrator/public health endpoints.
pub async fn readiness_detailed(State(registry): State<HealthRegistry>) -> Response {
    let report = registry.check_all().await;
    let status = if report.healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(report.to_detailed_json())).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reports_ok_when_empty_or_passing() {
        let registry = HealthRegistry::new().with_check_fn("ok", || async { Ok(()) });
        let report = registry.check_all().await;
        assert!(report.healthy);
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.to_json()["status"], "ok");
        assert_eq!(report.to_detailed_json()["status"], "ok");
    }

    #[tokio::test]
    async fn public_report_omits_unhealthy_check_detail() {
        let registry = HealthRegistry::new()
            .with_check_fn("db", || async { Err("connection refused".to_owned()) });
        let report = registry.check_all().await;
        assert!(!report.healthy);
        assert_eq!(report.to_json()["status"], "unhealthy");
        assert_eq!(report.to_json()["checks"]["db"]["status"], "unhealthy");
        assert!(report.to_json()["checks"]["db"].get("detail").is_none());
        assert_eq!(
            report.to_detailed_json()["checks"]["db"]["detail"],
            "connection refused"
        );
    }
}
