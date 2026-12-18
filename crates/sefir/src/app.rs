use std::fmt;
use std::net::SocketAddr;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::response::{IntoResponse, Response};
#[cfg(any(feature = "openapi", feature = "observe"))]
use axum::routing::get;
#[cfg(feature = "openapi")]
use sefir_core::RouteSpec;
use sefir_core::{ApiError, DebugSettings, RouteEntry, SefirState};
#[cfg(feature = "docs")]
use sefir_openapi::docs_html;
#[cfg(feature = "openapi")]
use sefir_openapi::{OpenApiConfig, build_document};
use sefir_security::Security;
use tokio::net::TcpListener;
use tower::ServiceBuilder;
use tower_http::ServiceBuilderExt;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::request_id::MakeRequestUuid;
use tower_http::trace::TraceLayer;

/// The Sefir application builder.
///
/// `App` collects typed state, explicitly registered routes, and optional
/// OpenAPI/documentation configuration. Builder methods can be called in any
/// order; routes are finalized by [`App::into_router`] or [`App::serve`].
///
/// ```no_run
/// use sefir::prelude::*;
/// use serde::Deserialize;
///
/// #[derive(Deserialize, Schema, Validate)]
/// struct Greeting {
///     #[validate(length(min = 1, max = 50))]
///     name: String,
/// }
///
/// #[post("/greet", status = 201, tag = "greetings")]
/// async fn greet(
///     Validated(Json(input)): Validated<Json<Greeting>>,
/// ) -> ApiResult<Json<String>> {
///     Ok(Json(format!("Hello, {}!", input.name)))
/// }
///
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let app = App::new()
///         .routes(routes![greet])
///         .openapi("Greeting API", "1.0.0")
///         .docs("/docs");
///     app.serve("127.0.0.1:3000".parse()?).await?;
///     Ok(())
/// }
/// ```
pub struct App {
    router: Router<SefirState>,
    state: SefirState,
    security: Security,
    #[cfg(feature = "openapi")]
    specs: Vec<RouteSpec>,
    #[cfg(feature = "openapi")]
    openapi: Option<(String, String)>,
    #[cfg(feature = "openapi")]
    openapi_description: Option<String>,
    #[cfg(feature = "docs")]
    docs_path: Option<String>,
    #[cfg(feature = "mcp")]
    mcp: Option<crate::mcp::McpConfig>,
    #[cfg(feature = "observe")]
    observe: Option<sefir_observe::ObserveConfig>,
    #[cfg(feature = "data")]
    idempotency: Option<sefir_data::Idempotency>,
    debug_settings: DebugSettings,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    /// Creates an empty application with no routes or state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            router: Router::<SefirState>::new(),
            state: SefirState::new(),
            security: Security::default(),
            #[cfg(feature = "openapi")]
            specs: Vec::new(),
            #[cfg(feature = "openapi")]
            openapi: None,
            #[cfg(feature = "openapi")]
            openapi_description: None,
            #[cfg(feature = "docs")]
            docs_path: None,
            #[cfg(feature = "mcp")]
            mcp: None,
            #[cfg(feature = "observe")]
            observe: None,
            #[cfg(feature = "data")]
            idempotency: None,
            debug_settings: DebugSettings::default(),
        }
    }

    /// Registers a cloneable value in application state.
    ///
    /// Handlers read it with `State<T>`. Registering the same type twice
    /// replaces the previous value; use newtype wrappers for multiple values of
    /// one type. Values are keyed by type, so this is not a service locator for
    /// request data; request-scoped values belong in extractors.
    pub fn state<T>(mut self, value: T) -> Self
    where
        T: Clone + Send + Sync + 'static,
    {
        self.state.insert(value);
        self
    }

    /// Replaces the HTTP security policy.
    ///
    /// `App::new()` starts with [`Security::default`]: security headers, URI
    /// and header limits, a 2 MiB body limit, a 30-second request timeout, and
    /// panic catching. Scheduling, rate limiting, host allowlists, HSTS and
    /// stricter limits are opt-in through [`Security`].
    #[must_use]
    pub fn security(mut self, security: Security) -> Self {
        self.security = security;
        self
    }

    /// Registers an authentication service on the application state.
    ///
    /// Handlers then use `AuthUser` or `OptionalAuthUser` extractors. The
    /// service aggregates the configured session manager, JWT verifier, and API
    /// key manager. Available only with the `auth` feature (enabled by
    /// default).
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn auth(mut self, auth: sefir_auth::AuthService) -> Self {
        self.state.insert(auth);
        self
    }

    /// Registers one route returned by a route macro's hidden module.
    #[must_use]
    pub fn route(mut self, entry: RouteEntry) -> Self {
        let router = std::mem::take(&mut self.router);
        let (router, _spec) = entry.register(router);
        self.router = router;
        #[cfg(feature = "openapi")]
        self.specs.push(_spec);
        self
    }

    /// Registers routes, usually with `routes![handler_a, handler_b]`.
    #[must_use]
    pub fn routes<I>(mut self, routes: I) -> Self
    where
        I: IntoIterator<Item = RouteEntry>,
    {
        for entry in routes {
            let router = std::mem::take(&mut self.router);
            let (router, _spec) = entry.register(router);
            self.router = router;
            #[cfg(feature = "openapi")]
            self.specs.push(_spec);
        }
        self
    }

    /// Enables OpenAPI 3.1 generation with the given title and version.
    ///
    /// The JSON document is served at `/openapi.json`; the interactive docs
    /// page is opt-in through [`App::docs`]. Available only with the `openapi`
    /// feature (enabled by default).
    #[cfg(feature = "openapi")]
    #[must_use]
    pub fn openapi(mut self, title: impl Into<String>, version: impl Into<String>) -> Self {
        self.openapi = Some((title.into(), version.into()));
        self
    }

    /// Sets the description used in the OpenAPI `info` object.
    ///
    /// Available only with the `openapi` feature (enabled by default).
    #[cfg(feature = "openapi")]
    #[must_use]
    pub fn openapi_description(mut self, description: impl Into<String>) -> Self {
        self.openapi_description = Some(description.into());
        self
    }

    /// Serves the interactive API reference at `path`.
    ///
    /// This method does not panic when called without [`App::openapi`]; in that
    /// case no docs routes are added. Enable docs only where exposing your API
    /// surface is intended, and prefer disabling them in production. Available
    /// only with the `docs` feature (enabled by default, requires `openapi`).
    #[cfg(feature = "docs")]
    #[must_use]
    pub fn docs(mut self, path: impl Into<String>) -> Self {
        self.docs_path = Some(path.into());
        self
    }

    /// Registers explicit debug-only switches for production preflight.
    ///
    /// These flags are disabled by default; enabling any makes
    /// [`App::production_issues`] report an issue so a misconfigured debug
    /// deployment cannot silently pass `validate_production()`.
    #[must_use]
    pub fn debug_settings(mut self, settings: DebugSettings) -> Self {
        self.debug_settings = settings;
        self
    }

    /// Enables the read-only MCP endpoint (JSON-RPC 2.0 over HTTP `POST`).
    ///
    /// AI coding assistants can connect to the endpoint and inspect registered
    /// routes, route schemas, the generated OpenAPI document, and Sefir coding
    /// conventions. The endpoint never executes handlers or reads application
    /// state. Available only with the `mcp` feature (which implies `openapi`).
    ///
    /// The endpoint is intended for development/internal use:
    /// [`App::validate_production`] reports it unless
    /// [`crate::McpConfig::allow_in_production`] is set explicitly.
    #[cfg(feature = "mcp")]
    #[must_use]
    pub fn mcp(mut self, config: crate::mcp::McpConfig) -> Self {
        self.mcp = Some(config);
        self
    }

    /// Enables observability endpoints: Prometheus metrics, liveness, and
    /// readiness checks.
    ///
    /// Defaults mount `GET /metrics`, `GET /healthz`, and `GET /readyz`, and
    /// wrap the application with request-count, in-flight, and latency
    /// metrics. Paths and checks are configurable through
    /// [`sefir_observe::ObserveConfig`]. Available only with the `observe`
    /// feature.
    #[cfg(feature = "observe")]
    #[must_use]
    pub fn observe(mut self, config: sefir_observe::ObserveConfig) -> Self {
        self.observe = Some(config);
        self
    }

    /// Enables idempotency-key replay protection for unsafe methods.
    ///
    /// Requests carrying the configured header (default `Idempotency-Key`)
    /// on `POST`, `PUT`, `PATCH`, or `DELETE` are fingerprinted and their
    /// non-5xx responses are replayed for repeats within the TTL. Available
    /// only with the `data` feature.
    #[cfg(feature = "data")]
    #[must_use]
    pub fn idempotency(mut self, idempotency: sefir_data::Idempotency) -> Self {
        self.idempotency = Some(idempotency);
        self
    }

    /// Returns configuration problems that make this app unsuitable for an
    /// internet-facing production deployment.
    ///
    /// Reported issues currently include an empty security host allowlist, a
    /// disabled request timeout, and interactive docs being enabled. This is
    /// an initial fail-closed preflight, not a complete security audit.
    #[must_use]
    pub fn production_issues(&self) -> Vec<&'static str> {
        #[allow(unused_mut)]
        let mut issues = self.security.production_issues();
        #[cfg(feature = "auth")]
        if let Some(auth) = self.state.get::<sefir_auth::AuthService>() {
            issues.extend(auth.production_issues());
        }
        #[cfg(feature = "docs")]
        if self.docs_path.is_some() {
            issues.push(
                "interactive docs are enabled; build the app without .docs(...) or protect the docs path at the edge",
            );
        }
        #[cfg(feature = "mcp")]
        if self
            .mcp
            .as_ref()
            .is_some_and(|config| !config.allow_in_production)
        {
            issues.push(
                "MCP endpoint is enabled for AI coding assistants; disable .mcp(...) in production or set McpConfig::allow_in_production(true) behind your own access control",
            );
        }
        #[cfg(feature = "observe")]
        if let Some(observe) = &self.observe {
            issues.extend(observe.production_issues());
        }
        issues.extend(self.debug_settings.production_issues());
        issues
    }

    /// Refuses a production configuration when [`App::production_issues`]
    /// reports any problem.
    ///
    /// Call this in `main` before serving when the same binary runs in
    /// production. The recommended pattern is to make production settings
    /// explicit (for example, behind a `--production` flag or environment
    /// check) and treat an error here as fatal:
    ///
    /// ```no_run
    /// # use sefir::prelude::*;
    /// # fn build_app() -> App { App::new() }
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let app = build_app();
    /// if std::env::var("SEFIR_ENV").as_deref() == Ok("production") {
    ///     app.validate_production()?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn validate_production(&self) -> Result<(), ProductionConfigError> {
        let issues = self.production_issues();
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ProductionConfigError { issues })
        }
    }

    /// Finalizes the application into a stateless HTTP router.
    ///
    /// This is an escape hatch for embedding Sefir in an existing Axum/Tower
    /// stack. It applies request ID generation and propagation, tracing, and
    /// Problem Details fallbacks for unknown routes and methods.
    #[allow(unused_mut)]
    pub fn into_router(mut self) -> Router {
        let mut router = self.router;

        #[cfg(feature = "mcp")]
        let mcp_snapshot = self.mcp.take().map(|config| {
            let (title, version, description) = match &self.openapi {
                Some((title, version)) => (
                    title.clone(),
                    version.clone(),
                    self.openapi_description.clone(),
                ),
                None => (
                    "Sefir API".to_owned(),
                    env!("CARGO_PKG_VERSION").to_owned(),
                    None,
                ),
            };
            let mut openapi_config = OpenApiConfig::new(title, version);
            openapi_config.description = description;
            let document = build_document(&openapi_config, &self.specs);
            (config, self.specs.clone(), document)
        });

        #[cfg(feature = "openapi")]
        if let Some((title, version)) = self.openapi.take() {
            let mut config = OpenApiConfig::new(title, version);
            config.description = self.openapi_description.take();
            let document = build_document(&config, &self.specs);
            let spec_path = config.spec_path.clone();
            let spec_handler = {
                let document = document.clone();
                move || {
                    let document = document.clone();
                    async move { axum::Json(document) }
                }
            };
            router = router.route(&spec_path, get(spec_handler));

            #[cfg(feature = "docs")]
            if let Some(docs_path) = self.docs_path.take() {
                let html = docs_html(&config);
                let docs_handler = move || {
                    let html = html.clone();
                    async move { axum::response::Html(html) }
                };
                router = router.route(&docs_path, get(docs_handler));
            }
        }

        #[cfg(feature = "mcp")]
        if let Some((config, routes, document)) = mcp_snapshot {
            router = crate::mcp::attach(router, config, routes, document);
        }

        #[cfg(feature = "observe")]
        let observe_metrics = if let Some(config) = self.observe.take() {
            let metrics = sefir_observe::Metrics::new();
            #[cfg(feature = "otel")]
            let otel_layer = match config.otel.clone() {
                Some(otel_config) => {
                    let buffer = sefir_observe::OtelTraceBuffer::new();
                    match sefir_observe::OtelExporter::start(
                        metrics.clone(),
                        buffer.clone(),
                        otel_config,
                    ) {
                        Ok(exporter) => {
                            self.state.insert(exporter);
                            Some(axum::middleware::from_fn_with_state(
                                buffer,
                                sefir_observe::otel_trace_middleware,
                            ))
                        }
                        Err(error) => {
                            tracing::error!(%error, "OTEL exporter configuration is invalid");
                            None
                        }
                    }
                }
                None => None,
            };
            if let Some(path) = config.metrics_path.clone() {
                let metrics = metrics.clone();
                router = router.route(
                    &path,
                    get(move || {
                        let metrics = metrics.clone();
                        async move { sefir_observe::prometheus_response(&metrics) }
                    }),
                );
            }
            if let Some(path) = config.liveness_path.clone() {
                router = router.route(&path, get(sefir_observe::liveness));
            }
            if let Some(path) = config.readiness_path.clone() {
                self.state.insert(config.health.clone());
                if config.expose_check_details {
                    router = router.route(&path, get(sefir_observe::readiness_detailed));
                } else {
                    router = router.route(&path, get(sefir_observe::readiness));
                }
            }
            #[cfg(feature = "otel")]
            {
                (Some(metrics), otel_layer)
            }
            #[cfg(not(feature = "otel"))]
            {
                Some(metrics)
            }
        } else {
            #[cfg(feature = "otel")]
            {
                (None, None)
            }
            #[cfg(not(feature = "otel"))]
            {
                None
            }
        };

        let router = router
            .fallback(not_found_fallback)
            .method_not_allowed_fallback(method_not_allowed_fallback);

        let body_limit = self.security.max_body_bytes_limit();
        let security_layer =
            axum::middleware::from_fn_with_state(self.security, sefir_security::middleware);

        // ServiceBuilder applies layers outermost-first. Incoming requests pass
        // through request-ID replacement, tracing, security checks, panic
        // catching, and body limiting before reaching a handler. Responses walk
        // back out, so security headers and request IDs are present even on
        // middleware-generated errors and caught panics.
        let layers = ServiceBuilder::new()
            .layer(axum::middleware::from_fn(strip_untrusted_request_id))
            .set_x_request_id(MakeRequestUuid)
            .layer(TraceLayer::new_for_http())
            .propagate_x_request_id()
            .layer(security_layer)
            .layer(CatchPanicLayer::custom(handle_panic))
            .layer(DefaultBodyLimit::max(body_limit));

        let router = router.layer(layers);
        #[cfg(feature = "data")]
        let router = match self.idempotency.take() {
            Some(idempotency) => router.layer(axum::middleware::from_fn_with_state(
                idempotency,
                sefir_data::idempotency_middleware,
            )),
            None => router,
        };
        #[cfg(all(feature = "observe", not(feature = "otel")))]
        let router = match observe_metrics {
            Some(metrics) => router.layer(axum::middleware::from_fn_with_state(
                metrics,
                sefir_observe::middleware,
            )),
            None => router,
        };
        #[cfg(feature = "otel")]
        let router = {
            let (metrics, otel_layer) = observe_metrics;
            let router = match metrics {
                Some(metrics) => router.layer(axum::middleware::from_fn_with_state(
                    metrics,
                    sefir_observe::middleware,
                )),
                None => router,
            };
            match otel_layer {
                Some(layer) => router.layer(layer),
                None => router,
            }
        };
        router.with_state(self.state)
    }

    /// Binds `addr` and serves the application until a shutdown signal arrives.
    ///
    /// `Ctrl+C` and, on Unix, `SIGTERM` trigger graceful shutdown. The returned
    /// error is an I/O error from binding or serving.
    pub async fn serve(self, addr: SocketAddr) -> std::io::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        self.serve_listener(listener).await
    }

    /// Serves the application on an already-bound listener.
    ///
    /// Useful for tests and for binding to an ephemeral port (`127.0.0.1:0`).
    pub async fn serve_listener(self, listener: TcpListener) -> std::io::Result<()> {
        let address = listener.local_addr().ok();
        tracing::info!(?address, "Sefir server listening");
        axum::serve(
            listener,
            self.into_router()
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
    }
}

/// Error returned by [`App::validate_production`] when production
/// configuration is unsafe or incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductionConfigError {
    issues: Vec<&'static str>,
}

impl ProductionConfigError {
    /// Returns the individual configuration problems.
    #[must_use]
    pub fn issues(&self) -> &[&'static str] {
        &self.issues
    }
}

impl fmt::Display for ProductionConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refusing production configuration: ")?;
        for (index, issue) in self.issues.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            f.write_str(issue)?;
        }
        Ok(())
    }
}

impl std::error::Error for ProductionConfigError {}

fn handle_panic(payload: Box<dyn std::any::Any + Send>) -> Response {
    let message = if let Some(message) = payload.downcast_ref::<&'static str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_owned()
    };
    tracing::error!(panic = %message, "handler panicked; returning sanitized 500 response");
    ApiError::internal("An unexpected error occurred.").into_response()
}

/// Removes client-supplied request IDs so they cannot spoof correlation IDs or
/// inject content into logs. A fresh ID is generated by the next layer.
async fn strip_untrusted_request_id(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    request.headers_mut().remove("x-request-id");
    next.run(request).await
}

async fn not_found_fallback() -> ApiError {
    ApiError::not_found("The requested endpoint does not exist.")
}

async fn method_not_allowed_fallback() -> ApiError {
    ApiError::method_not_allowed("The requested method is not allowed for this endpoint.")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to install Ctrl+C handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received; draining connections");
}
