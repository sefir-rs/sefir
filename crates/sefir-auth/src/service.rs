//! Request authentication service and Axum extractors.

use std::ops::Deref;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use http::request::Parts;
use http::{HeaderMap, Method, StatusCode, header};
use sefir_core::{ApiError, SefirState};

use crate::api_key::{API_KEY_PREFIX, ApiKeyManager};
use crate::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use crate::jwt::JwtVerifier;
use crate::rbac::{AuthContext, AuthMethod, Rbac};
use crate::session::SessionManager;

/// Header carrying the per-session CSRF token on unsafe requests.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Aggregates optional authentication mechanisms.
///
/// Register a clone on the application state with `App::auth(service)` (or
/// `App::state(service)`) so that [`AuthUser`] and [`OptionalAuthUser`] can
/// find it.
///
/// Credential precedence:
///
/// 1. An `Authorization: Bearer ...` header is authoritative. If it is present
///    but malformed or invalid, the request fails with `401`; it never falls
///    back to a session cookie. Values starting with `sfk_` are verified as API
///    keys; all other values are verified as JWTs.
/// 2. Without an `Authorization` header, the session cookie is read and looked
///    up in the session store.
///
/// Unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`, and any method other than
/// `GET`, `HEAD`, `OPTIONS`) authenticated by a session require a valid
/// `X-CSRF-Token` header. API-key and JWT authentication do not require CSRF
/// because they are not ambient cookie credentials.
#[derive(Clone, Default)]
pub struct AuthService {
    sessions: Option<SessionManager>,
    jwt: Option<JwtVerifier>,
    api_keys: Option<ApiKeyManager>,
    audit_sink: Option<Arc<dyn AuditSink>>,
}

impl std::fmt::Debug for AuthService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthService")
            .field("sessions", &self.sessions.is_some())
            .field("jwt", &self.jwt.is_some())
            .field("api_keys", &self.api_keys.is_some())
            .field("audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl AuthService {
    /// Creates a service with no mechanisms enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables cookie-based sessions.
    #[must_use]
    pub fn with_sessions(mut self, sessions: SessionManager) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// Enables bearer JWTs verified by `jwt`.
    #[must_use]
    pub fn with_jwt(mut self, jwt: JwtVerifier) -> Self {
        self.jwt = Some(jwt);
        self
    }

    /// Enables bearer API keys managed by `api_keys`.
    #[must_use]
    pub fn with_api_keys(mut self, api_keys: ApiKeyManager) -> Self {
        self.api_keys = Some(api_keys);
        self
    }

    /// Attaches an audit sink that receives authentication outcomes.
    ///
    /// The service emits `authentication_succeeded`, `authentication_failed`,
    /// and `csrf_failed` events without tokens, cookies, or passwords. Login,
    /// logout, and refresh handlers can emit their own events through
    /// [`AuthService::emit`].
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// Returns configuration problems that make this authentication service
    /// unsuitable for an internet-facing production deployment.
    ///
    /// Reported issues include local-development session cookies (missing
    /// `Secure` or `__Host-` prefix), JWT verification with the `typ` check
    /// disabled or excessive clock-skew leeway, and authentication enabled
    /// without an explicit audit sink. This is a configuration preflight, not
    /// a substitute for a security review.
    #[must_use]
    pub fn production_issues(&self) -> Vec<&'static str> {
        let mut issues = Vec::new();
        if let Some(sessions) = &self.sessions {
            let config = sessions.config();
            if !config.cookie_secure {
                issues.push(
                    "session cookies are not marked Secure; replace SessionConfig::for_local_development() with SessionConfig::default() for production",
                );
            }
            if !config.cookie_name.starts_with("__Host-") {
                issues.push(
                    "session cookie name does not use the __Host- prefix; use the default hardened session cookie in production",
                );
            }
        }
        if let Some(jwt) = &self.jwt {
            let config = jwt.config();
            if config.required_typ.is_none() {
                issues.push(
                    "JWT verification accepts tokens without a required typ header; keep the default typ: JWT check for production",
                );
            }
            if config.leeway_secs > 300 {
                issues.push(
                    "JWT clock-skew leeway is greater than 300 seconds; reduce JwtConfig::leeway_secs for production",
                );
            }
        }
        if (self.sessions.is_some() || self.jwt.is_some() || self.api_keys.is_some())
            && self.audit_sink.is_none()
        {
            issues.push(
                "authentication is enabled without an audit sink; attach an AuditSink with AuthService::with_audit_sink before production",
            );
        }
        issues
    }

    /// Emits an application-defined audit event through the configured sink.
    pub fn emit(&self, event: AuditEvent) {
        if let Some(sink) = &self.audit_sink {
            sink.record(event);
        }
    }

    fn record(
        &self,
        action: AuditAction,
        outcome: AuditOutcome,
        subject: Option<&str>,
        method: Option<AuthMethod>,
        reason: Option<&str>,
    ) {
        let Some(sink) = &self.audit_sink else {
            return;
        };
        let mut event = AuditEvent::new(action, outcome);
        if let Some(subject) = subject {
            event = event.with_subject(subject);
        }
        if let Some(method) = method {
            event = event.with_method(method);
        }
        if let Some(reason) = reason {
            event = event.with_reason(reason);
        }
        sink.record(event);
    }

    /// Authenticates a request from its headers and method.
    ///
    /// Returns `Ok(None)` when no credential was presented. Returns `401`
    /// Problem Details for presented-but-invalid credentials, `403` with code
    /// `csrf_failed` when session authentication on an unsafe method lacks a
    /// valid CSRF token, and a sanitized `500` for store failures.
    ///
    /// # Errors
    ///
    /// Returns client-safe [`ApiError`] values as described above.
    pub async fn authenticate(&self, parts: &mut Parts) -> Result<Option<AuthContext>, ApiError> {
        self.authenticate_headers(&parts.method, &parts.headers)
            .await
    }

    /// Authenticates a request from an explicit HTTP method and headers.
    ///
    /// This is the header-only counterpart of [`AuthService::authenticate`]
    /// used by middleware and custom integration points (such as an MCP
    /// authorizer) that do not own a full request `Parts`. Unsafe methods still
    /// require a valid `X-CSRF-Token` when the caller authenticates with a
    /// session cookie.
    ///
    /// # Errors
    ///
    /// Returns the same client-safe [`ApiError`] values as
    /// [`AuthService::authenticate`].
    pub async fn authenticate_headers(
        &self,
        method: &Method,
        headers: &HeaderMap,
    ) -> Result<Option<AuthContext>, ApiError> {
        if let Some(value) = headers.get(header::AUTHORIZATION) {
            let Ok(value) = value.to_str() else {
                self.record(
                    AuditAction::AuthenticationFailed,
                    AuditOutcome::Failure,
                    None,
                    None,
                    Some("malformed_authorization"),
                );
                return Err(unauthorized());
            };
            let Some((scheme, token)) = value.split_once(' ') else {
                self.record(
                    AuditAction::AuthenticationFailed,
                    AuditOutcome::Failure,
                    None,
                    None,
                    Some("malformed_authorization"),
                );
                return Err(unauthorized());
            };
            if !scheme.eq_ignore_ascii_case("bearer")
                || token.is_empty()
                || token.contains(char::is_whitespace)
            {
                self.record(
                    AuditAction::AuthenticationFailed,
                    AuditOutcome::Failure,
                    None,
                    None,
                    Some("malformed_authorization"),
                );
                return Err(unauthorized());
            }

            if token.starts_with(API_KEY_PREFIX) {
                let Some(manager) = &self.api_keys else {
                    self.record(
                        AuditAction::AuthenticationFailed,
                        AuditOutcome::Failure,
                        None,
                        Some(AuthMethod::ApiKey),
                        Some("api_keys_disabled"),
                    );
                    return Err(unauthorized());
                };
                let record = match manager.verify(token).await {
                    Ok(Some(record)) => record,
                    Ok(None) => {
                        self.record(
                            AuditAction::AuthenticationFailed,
                            AuditOutcome::Failure,
                            None,
                            Some(AuthMethod::ApiKey),
                            Some("invalid_api_key"),
                        );
                        return Err(unauthorized());
                    }
                    Err(error) => {
                        self.record(
                            AuditAction::AuthenticationFailed,
                            AuditOutcome::Failure,
                            None,
                            Some(AuthMethod::ApiKey),
                            Some("api_key_store_error"),
                        );
                        return Err(ApiError::internal_from(error));
                    }
                };
                self.record(
                    AuditAction::AuthenticationSucceeded,
                    AuditOutcome::Success,
                    Some(&record.subject),
                    Some(AuthMethod::ApiKey),
                    None,
                );
                return Ok(Some(AuthContext {
                    subject: record.subject,
                    roles: record.roles,
                    scopes: record.scopes,
                    method: AuthMethod::ApiKey,
                    session_id: None,
                }));
            }

            let Some(verifier) = &self.jwt else {
                self.record(
                    AuditAction::AuthenticationFailed,
                    AuditOutcome::Failure,
                    None,
                    Some(AuthMethod::Jwt),
                    Some("jwt_disabled"),
                );
                return Err(unauthorized());
            };
            let claims = match verifier.verify(token) {
                Ok(claims) => claims,
                Err(error) => {
                    tracing::debug!(%error, "JWT authentication failed");
                    self.record(
                        AuditAction::AuthenticationFailed,
                        AuditOutcome::Failure,
                        None,
                        Some(AuthMethod::Jwt),
                        Some("invalid_jwt"),
                    );
                    return Err(unauthorized());
                }
            };
            self.record(
                AuditAction::AuthenticationSucceeded,
                AuditOutcome::Success,
                Some(&claims.sub),
                Some(AuthMethod::Jwt),
                None,
            );
            return Ok(Some(AuthContext {
                subject: claims.sub,
                roles: claims.roles,
                scopes: claims.scopes,
                method: AuthMethod::Jwt,
                session_id: None,
            }));
        }

        let Some(sessions) = &self.sessions else {
            return Ok(None);
        };
        let Some(token) = sessions.extract_token(headers) else {
            return Ok(None);
        };
        let record = match sessions.authenticate(&token).await {
            Ok(Some(record)) => record,
            Ok(None) => {
                self.record(
                    AuditAction::AuthenticationFailed,
                    AuditOutcome::Failure,
                    None,
                    Some(AuthMethod::Session),
                    Some("invalid_session"),
                );
                return Ok(None);
            }
            Err(error) => {
                self.record(
                    AuditAction::AuthenticationFailed,
                    AuditOutcome::Failure,
                    None,
                    Some(AuthMethod::Session),
                    Some("session_store_error"),
                );
                return Err(ApiError::internal_from(error));
            }
        };

        if requires_csrf(method) {
            let presented = single_header(headers, CSRF_HEADER);
            if !presented.is_some_and(|token| sessions.verify_csrf(&record, token)) {
                self.record(
                    AuditAction::CsrfFailed,
                    AuditOutcome::Denied,
                    Some(&record.subject),
                    Some(AuthMethod::Session),
                    Some("csrf_token_missing_or_invalid"),
                );
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "csrf_failed",
                    "CSRF token is missing or invalid.",
                ));
            }
        }

        self.record(
            AuditAction::AuthenticationSucceeded,
            AuditOutcome::Success,
            Some(&record.subject),
            Some(AuthMethod::Session),
            None,
        );
        Ok(Some(AuthContext {
            subject: record.subject,
            roles: record.roles,
            scopes: record.scopes,
            method: AuthMethod::Session,
            session_id: Some(record.id),
        }))
    }
}

/// An authenticated principal extracted from the request.
///
/// Using this extractor requires an [`AuthService`] on the application state.
/// Missing or invalid credentials produce `401` Problem Details; lacking a
/// role, permission, scope, or ownership produces `403`.
///
/// Authorization checks are explicit: validation of who the caller is never
/// implies that the caller may access a particular resource.
#[derive(Debug, Clone)]
pub struct AuthUser(AuthContext);

impl AuthUser {
    /// Returns the underlying authentication context.
    #[must_use]
    pub fn context(&self) -> &AuthContext {
        &self.0
    }

    /// Consumes the extractor and returns the context.
    #[must_use]
    pub fn into_inner(self) -> AuthContext {
        self.0
    }

    /// Returns the authenticated subject.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.0.subject
    }

    /// Returns how the request was authenticated.
    #[must_use]
    pub fn method(&self) -> AuthMethod {
        self.0.method
    }

    /// Returns `true` when the principal has `role`.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        self.0.has_role(role)
    }

    /// Returns `true` when the principal has any of `roles`.
    #[must_use]
    pub fn has_any_role(&self, roles: &[&str]) -> bool {
        self.0.has_any_role(roles)
    }

    /// Returns `true` when the principal has `scope`.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.0.has_scope(scope)
    }

    /// Returns `true` when any of the principal's roles grants `permission` in
    /// `rbac`.
    #[must_use]
    pub fn has_permission(&self, rbac: &Rbac, permission: &str) -> bool {
        self.0.has_permission(rbac, permission)
    }

    /// Requires the exact role, returning `403 forbidden` otherwise.
    ///
    /// # Errors
    ///
    /// Returns a generic `403` Problem Details when the role is missing.
    pub fn require_role(&self, role: &str) -> Result<(), ApiError> {
        if self.has_role(role) {
            Ok(())
        } else {
            Err(forbidden())
        }
    }

    /// Requires at least one of the listed roles, returning `403 forbidden`
    /// otherwise.
    ///
    /// # Errors
    ///
    /// Returns a generic `403` Problem Details when no listed role is present.
    pub fn require_any_role(&self, roles: &[&str]) -> Result<(), ApiError> {
        if self.has_any_role(roles) {
            Ok(())
        } else {
            Err(forbidden())
        }
    }

    /// Requires the exact scope, returning `403 insufficient_scope` otherwise.
    ///
    /// # Errors
    ///
    /// Returns a `403` Problem Details when the scope is missing.
    pub fn require_scope(&self, scope: &str) -> Result<(), ApiError> {
        if self.has_scope(scope) {
            Ok(())
        } else {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "The authenticated principal lacks the required scope.",
            ))
        }
    }

    /// Requires `permission` to be granted to one of the principal's roles in
    /// `rbac`, returning `403 forbidden` otherwise.
    ///
    /// # Errors
    ///
    /// Returns a generic `403` Problem Details when the permission is missing.
    pub fn require_permission(&self, rbac: &Rbac, permission: &str) -> Result<(), ApiError> {
        if self.has_permission(rbac, permission) {
            Ok(())
        } else {
            Err(forbidden())
        }
    }

    /// Requires the authenticated subject to equal `expected`, for example the
    /// owner id loaded from a resource record. Returns `403 forbidden`
    /// otherwise; do not use this to reveal whether another subject exists.
    ///
    /// # Errors
    ///
    /// Returns a generic `403` Problem Details when subjects differ.
    pub fn require_subject(&self, expected: &str) -> Result<(), ApiError> {
        if self.0.subject == expected {
            Ok(())
        } else {
            Err(forbidden())
        }
    }
}

impl Deref for AuthUser {
    type Target = AuthContext;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// An optional authenticated principal.
///
/// Missing credentials produce `None`. Presented-but-invalid credentials and
/// session CSRF failures still produce `401`/`403` errors so that unsafe
/// requests with a bad CSRF token are never silently treated as anonymous.
#[derive(Debug, Clone)]
pub struct OptionalAuthUser(Option<AuthContext>);

impl OptionalAuthUser {
    /// Returns the authentication context when present.
    #[must_use]
    pub fn context(&self) -> Option<&AuthContext> {
        self.0.as_ref()
    }

    /// Consumes the extractor and returns the optional context.
    #[must_use]
    pub fn into_inner(self) -> Option<AuthContext> {
        self.0
    }

    /// Returns `true` when a principal was authenticated.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        self.0.is_some()
    }
}

impl FromRequestParts<SefirState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SefirState,
    ) -> Result<Self, Self::Rejection> {
        let service = auth_service(state)?;
        let context = service
            .authenticate(parts)
            .await?
            .ok_or_else(unauthorized)?;
        Ok(Self(context))
    }
}

impl FromRequestParts<SefirState> for OptionalAuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SefirState,
    ) -> Result<Self, Self::Rejection> {
        let service = auth_service(state)?;
        Ok(Self(service.authenticate(parts).await?))
    }
}

fn auth_service(state: &SefirState) -> Result<AuthService, ApiError> {
    state.get::<AuthService>().ok_or_else(|| {
        ApiError::internal_from(
            "AuthService is not registered; add it with App::auth(service) or App::state(service)",
        )
    })
}

fn unauthorized() -> ApiError {
    ApiError::unauthorized("Authentication is required.")
}

fn forbidden() -> ApiError {
    ApiError::forbidden("You do not have permission to perform this action.")
}

fn requires_csrf(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_is_required_for_every_method_except_get_head_options() {
        assert!(!requires_csrf(&Method::GET));
        assert!(!requires_csrf(&Method::HEAD));
        assert!(!requires_csrf(&Method::OPTIONS));
        assert!(requires_csrf(&Method::POST));
        assert!(requires_csrf(&Method::PUT));
        assert!(requires_csrf(&Method::PATCH));
        assert!(requires_csrf(&Method::DELETE));
        assert!(requires_csrf(&Method::TRACE));
    }

    #[test]
    fn single_header_rejects_missing_and_repeated_headers() {
        let mut headers = HeaderMap::new();
        assert!(single_header(&headers, CSRF_HEADER).is_none());

        headers.insert(CSRF_HEADER, "token-1".parse().expect("header value"));
        assert_eq!(single_header(&headers, CSRF_HEADER), Some("token-1"));

        headers.append(CSRF_HEADER, "token-2".parse().expect("header value"));
        assert!(single_header(&headers, CSRF_HEADER).is_none());
    }
}
