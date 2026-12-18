//! Structured authentication audit events and pluggable sinks.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::rbac::AuthMethod;

/// Security-relevant authentication actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// An authentication attempt produced a principal.
    AuthenticationSucceeded,
    /// Presented credentials were invalid or missing where required.
    AuthenticationFailed,
    /// A session-authenticated unsafe request failed its CSRF check.
    CsrfFailed,
    /// A refresh token was rotated successfully.
    RefreshRotated,
    /// A consumed refresh token was replayed; its family was revoked.
    RefreshReuseDetected,
    /// A refresh token was unknown, expired, or revoked.
    RefreshRejected,
    /// Application-defined login success event (emitted by login handlers).
    LoginSucceeded,
    /// Application-defined login failure event.
    LoginFailed,
    /// Application-defined logout/session revocation event.
    Logout,
    /// A user enrolled an MFA factor.
    MfaEnrolled,
    /// A login requires a second factor; a single-use challenge was issued.
    MfaChallengeIssued,
    /// A second factor (TOTP or recovery code) was verified.
    MfaVerified,
    /// A second-factor verification failed or its challenge was invalid/expired.
    MfaFailed,
    /// An administrator revoked a session.
    SessionRevoked,
    /// An administrator revoked a refresh-token family.
    RefreshFamilyRevoked,
    /// An administrator issued an API key.
    ApiKeyCreated,
    /// An administrator revoked an API key.
    ApiKeyRevoked,
    /// An authenticated session completed a recent re-authentication.
    Reauthenticated,
    /// A recent re-authentication attempt failed.
    ReauthenticationFailed,
    /// An authenticated principal was allowed to use the MCP endpoint.
    McpAccessAllowed,
    /// An MCP request was denied by authentication or permission policy.
    McpAccessDenied,
    /// An administrator created a user account.
    UserCreated,
    /// An administrator updated a user account.
    UserUpdated,
    /// An administrator deleted a user account.
    UserDeleted,
}

impl AuditAction {
    /// Returns the stable snake_case event name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticationSucceeded => "authentication_succeeded",
            Self::AuthenticationFailed => "authentication_failed",
            Self::CsrfFailed => "csrf_failed",
            Self::RefreshRotated => "refresh_rotated",
            Self::RefreshReuseDetected => "refresh_reuse_detected",
            Self::RefreshRejected => "refresh_rejected",
            Self::LoginSucceeded => "login_succeeded",
            Self::LoginFailed => "login_failed",
            Self::Logout => "logout",
            Self::MfaEnrolled => "mfa_enrolled",
            Self::MfaChallengeIssued => "mfa_challenge_issued",
            Self::MfaVerified => "mfa_verified",
            Self::MfaFailed => "mfa_failed",
            Self::SessionRevoked => "session_revoked",
            Self::RefreshFamilyRevoked => "refresh_family_revoked",
            Self::ApiKeyCreated => "api_key_created",
            Self::ApiKeyRevoked => "api_key_revoked",
            Self::Reauthenticated => "reauthenticated",
            Self::ReauthenticationFailed => "reauthentication_failed",
            Self::McpAccessAllowed => "mcp_access_allowed",
            Self::McpAccessDenied => "mcp_access_denied",
            Self::UserCreated => "user_created",
            Self::UserUpdated => "user_updated",
            Self::UserDeleted => "user_deleted",
        }
    }
}

/// Outcome of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// The action succeeded.
    Success,
    /// The action failed because of invalid input or credentials.
    Failure,
    /// The action was denied by policy (for example CSRF).
    Denied,
}

/// A secret-free authentication audit event.
///
/// Events intentionally have no field for passwords, raw tokens, cookies, API
/// keys, or full authorization headers. Use `subject`, `method`, a stable
/// machine-readable `reason`, and the timestamp for correlation with request
/// logs via `x-request-id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Action name.
    pub action: AuditAction,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Unix timestamp in seconds.
    pub at: u64,
    /// Authenticated or targeted subject, when known and non-sensitive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Authentication mechanism involved, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<AuthMethod>,
    /// Stable machine-readable reason code for failures or context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Public identifier of the affected object (session id, family id, API
    /// key id), when applicable. Never a secret or token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

impl AuditEvent {
    /// Creates an event with the current Unix timestamp.
    #[must_use]
    pub fn new(action: AuditAction, outcome: AuditOutcome) -> Self {
        Self {
            action,
            outcome,
            at: unix_secs(SystemTime::now()),
            subject: None,
            method: None,
            reason: None,
            target: None,
        }
    }

    /// Attaches the subject.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Attaches the authentication method.
    #[must_use]
    pub fn with_method(mut self, method: AuthMethod) -> Self {
        self.method = Some(method);
        self
    }

    /// Attaches a stable reason code. Never pass secrets or free-form user
    /// input here.
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Sets an explicit timestamp (Unix seconds), useful for tests.
    #[must_use]
    pub fn with_timestamp(mut self, unix_seconds: u64) -> Self {
        self.at = unix_seconds;
        self
    }

    /// Attaches the public identifier of the affected object.
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }
}

/// Destination for audit events.
///
/// Implementations should be cheap and non-blocking on the request path (for
/// example, enqueue to a bounded channel or write to a structured logger).
/// `record` is synchronous and must not panic.
pub trait AuditSink: Send + Sync {
    /// Records one event.
    fn record(&self, event: AuditEvent);
}

/// In-memory audit sink for tests and small demos.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditSink {
    /// Creates an empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of recorded events.
    #[must_use]
    pub fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the number of recorded events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when no events were recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all recorded events.
    pub fn clear(&self) {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, event: AuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    }
}

/// A reference-counted audit sink that discards events.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn record(&self, _event: AuditEvent) {}
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_without_secret_fields_and_sink_records_them() {
        let sink = MemoryAuditSink::new();
        assert!(sink.is_empty());

        let event = AuditEvent::new(AuditAction::CsrfFailed, AuditOutcome::Denied)
            .with_subject("user-1")
            .with_method(AuthMethod::Session)
            .with_reason("csrf_token_missing")
            .with_timestamp(1_700_000_000);
        sink.record(event.clone());
        assert_eq!(sink.len(), 1);
        assert_eq!(sink.events(), vec![event.clone()]);

        let json = serde_json::to_string(&event).expect("serializes");
        assert!(json.contains("\"action\":\"csrf_failed\""));
        assert!(json.contains("\"outcome\":\"denied\""));
        assert!(json.contains("\"method\":\"session\""));
        assert!(!json.contains("password"));
        assert!(!json.contains("cookie"));
        assert!(!json.contains("authorization"));

        sink.clear();
        assert!(sink.is_empty());
    }

    #[test]
    fn action_names_are_stable_snake_case() {
        let cases = [
            (
                AuditAction::AuthenticationSucceeded,
                "authentication_succeeded",
            ),
            (AuditAction::AuthenticationFailed, "authentication_failed"),
            (AuditAction::CsrfFailed, "csrf_failed"),
            (AuditAction::RefreshRotated, "refresh_rotated"),
            (AuditAction::RefreshReuseDetected, "refresh_reuse_detected"),
            (AuditAction::RefreshRejected, "refresh_rejected"),
            (AuditAction::LoginSucceeded, "login_succeeded"),
            (AuditAction::LoginFailed, "login_failed"),
            (AuditAction::Logout, "logout"),
            (AuditAction::MfaEnrolled, "mfa_enrolled"),
            (AuditAction::MfaChallengeIssued, "mfa_challenge_issued"),
            (AuditAction::MfaVerified, "mfa_verified"),
            (AuditAction::MfaFailed, "mfa_failed"),
            (AuditAction::SessionRevoked, "session_revoked"),
            (AuditAction::RefreshFamilyRevoked, "refresh_family_revoked"),
            (AuditAction::ApiKeyCreated, "api_key_created"),
            (AuditAction::ApiKeyRevoked, "api_key_revoked"),
            (AuditAction::Reauthenticated, "reauthenticated"),
            (
                AuditAction::ReauthenticationFailed,
                "reauthentication_failed",
            ),
            (AuditAction::McpAccessAllowed, "mcp_access_allowed"),
            (AuditAction::McpAccessDenied, "mcp_access_denied"),
            (AuditAction::UserCreated, "user_created"),
            (AuditAction::UserUpdated, "user_updated"),
            (AuditAction::UserDeleted, "user_deleted"),
        ];
        for (action, expected) in cases {
            assert_eq!(action.as_str(), expected);
        }
    }
}
