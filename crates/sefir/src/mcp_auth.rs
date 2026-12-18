//! Built-in RBAC/authentication adapter for the read-only MCP endpoint.
//!
//! [`McpRbacAuthorizer`] authenticates MCP request headers through
//! [`sefir_auth::AuthService`] (API keys, JWTs, or sessions with CSRF) and
//! requires an explicit permission grant for the base MCP access plus each
//! tool/resource/prompt operation. Permission checks accept either a role grant
//! in [`sefir_auth::Rbac`] or a direct scope on the credential.
//!
//! Default permissions:
//!
//! | Operation | Permission |
//! |---|---|
//! | every request | `mcp:access` |
//! | `tools/list` | `mcp:tools:list` |
//! | `tools/call` tool `name` | `mcp:tool:<name>` |
//! | `resources/list` | `mcp:resources:list` |
//! | `resources/read` URI `uri` | `mcp:resource:<uri>` |
//! | `prompts/list` | `mcp:prompts:list` |
//! | `prompts/get` prompt `name` | `mcp:prompt:<name>` |
//! | hidden route metadata (when enabled) | `mcp:routes:hidden` |
//!
//! Override any per-target name with [`McpRbacAuthorizer::tool_permission`],
//! [`McpRbacAuthorizer::resource_permission`], or
//! [`McpRbacAuthorizer::prompt_permission`]. `initialize`, `ping`, and
//! `notifications/*` require only the base permission.
//!
//! Allowed and denied decisions are emitted to the `AuthService` audit sink as
//! `mcp_access_allowed` / `mcp_access_denied` events with the principal,
//! authentication method, and secret-free target label. Authentication failures
//! are still emitted by `AuthService` itself.

use std::collections::HashMap;

use async_trait::async_trait;
use http::{HeaderMap, Method, StatusCode};
use sefir_auth::{
    AuditAction, AuditEvent, AuditOutcome, AuthContext, AuthMethod, AuthService, Rbac,
};
use sefir_core::ApiError;

use crate::mcp::{McpAuthorizer, McpOperation};

/// Default base permission required for every MCP request.
pub const MCP_BASE_PERMISSION: &str = "mcp:access";
/// Default extra permission required when hidden route metadata is enabled.
pub const MCP_HIDDEN_ROUTES_PERMISSION: &str = "mcp:routes:hidden";

/// Authentication- and RBAC-backed [`McpAuthorizer`].
///
/// `AuthService` must be configured with the credential mechanisms the
/// deployment supports (API-key manager, JWT verifier, and/or session manager)
/// and, preferably, an audit sink. Role grants live in [`Rbac`]; a credential's
/// own scopes are also accepted when they exactly match a required permission.
#[derive(Debug, Clone)]
pub struct McpRbacAuthorizer {
    auth: AuthService,
    rbac: Rbac,
    base_permission: String,
    hidden_routes_permission: Option<String>,
    tool_permissions: HashMap<String, String>,
    resource_permissions: HashMap<String, String>,
    prompt_permissions: HashMap<String, String>,
}

impl McpRbacAuthorizer {
    /// Creates an authorizer requiring `mcp:access` plus per-operation
    /// permissions derived from the default naming scheme.
    #[must_use]
    pub fn new(auth: AuthService, rbac: Rbac) -> Self {
        Self {
            auth,
            rbac,
            base_permission: MCP_BASE_PERMISSION.to_owned(),
            hidden_routes_permission: Some(MCP_HIDDEN_ROUTES_PERMISSION.to_owned()),
            tool_permissions: HashMap::new(),
            resource_permissions: HashMap::new(),
            prompt_permissions: HashMap::new(),
        }
    }

    /// Replaces the base permission required for every request.
    #[must_use]
    pub fn base_permission(mut self, permission: impl Into<String>) -> Self {
        self.base_permission = permission.into();
        self
    }

    /// Replaces the extra permission required to reveal hidden route metadata
    /// when [`crate::McpConfig::allow_hidden_routes`] is enabled.
    #[must_use]
    pub fn hidden_routes_permission(mut self, permission: impl Into<String>) -> Self {
        self.hidden_routes_permission = Some(permission.into());
        self
    }

    /// Disables the extra hidden-route permission (only base/operation
    /// permissions are checked). Prefer granting a distinct permission when
    /// hidden routes are enabled.
    #[must_use]
    pub fn without_hidden_routes_permission(mut self) -> Self {
        self.hidden_routes_permission = None;
        self
    }

    /// Overrides the required permission for one MCP tool name.
    #[must_use]
    pub fn tool_permission(
        mut self,
        tool: impl Into<String>,
        permission: impl Into<String>,
    ) -> Self {
        self.tool_permissions.insert(tool.into(), permission.into());
        self
    }

    /// Overrides the required permission for one MCP resource URI.
    #[must_use]
    pub fn resource_permission(
        mut self,
        resource: impl Into<String>,
        permission: impl Into<String>,
    ) -> Self {
        self.resource_permissions
            .insert(resource.into(), permission.into());
        self
    }

    /// Overrides the required permission for one MCP prompt name.
    #[must_use]
    pub fn prompt_permission(
        mut self,
        prompt: impl Into<String>,
        permission: impl Into<String>,
    ) -> Self {
        self.prompt_permissions
            .insert(prompt.into(), permission.into());
        self
    }

    fn required_permissions(&self, operation: &McpOperation<'_>) -> Vec<String> {
        let mut required = vec![self.base_permission.clone()];
        match operation.method {
            "tools/list" => required.push("mcp:tools:list".to_owned()),
            "tools/call" => {
                if let Some(tool) = operation.tool {
                    required.push(
                        self.tool_permissions
                            .get(tool)
                            .cloned()
                            .unwrap_or_else(|| format!("mcp:tool:{tool}")),
                    );
                }
            }
            "resources/list" => required.push("mcp:resources:list".to_owned()),
            "resources/read" => {
                if let Some(resource) = operation.resource {
                    required.push(
                        self.resource_permissions
                            .get(resource)
                            .cloned()
                            .unwrap_or_else(|| format!("mcp:resource:{resource}")),
                    );
                }
            }
            "prompts/list" => required.push("mcp:prompts:list".to_owned()),
            "prompts/get" => {
                if let Some(prompt) = operation.prompt {
                    required.push(
                        self.prompt_permissions
                            .get(prompt)
                            .cloned()
                            .unwrap_or_else(|| format!("mcp:prompt:{prompt}")),
                    );
                }
            }
            _ => {}
        }
        if operation.include_hidden
            && let Some(permission) = &self.hidden_routes_permission
        {
            required.push(permission.clone());
        }
        required
    }

    fn allow(&self, context: &AuthContext, permission: &str) -> bool {
        context.has_permission(&self.rbac, permission) || context.has_scope(permission)
    }

    fn record_denied(
        &self,
        subject: Option<&str>,
        method: Option<AuthMethod>,
        reason: &str,
        target: &str,
    ) {
        let mut event = AuditEvent::new(AuditAction::McpAccessDenied, AuditOutcome::Denied)
            .with_reason(reason)
            .with_target(target);
        if let Some(subject) = subject {
            event = event.with_subject(subject);
        }
        if let Some(method) = method {
            event = event.with_method(method);
        }
        self.auth.emit(event);
    }
}

#[async_trait]
impl McpAuthorizer for McpRbacAuthorizer {
    async fn authorize(
        &self,
        headers: &HeaderMap,
        operation: &McpOperation<'_>,
    ) -> Result<(), ApiError> {
        let target = operation.target();
        let context = match self.auth.authenticate_headers(&Method::POST, headers).await {
            Ok(Some(context)) => context,
            Ok(None) => {
                self.record_denied(None, None, "unauthenticated", &target);
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Authentication is required for MCP requests.",
                ));
            }
            Err(error) => {
                let reason = if error.status() == StatusCode::FORBIDDEN {
                    "csrf_failed"
                } else {
                    "authentication_failed"
                };
                self.record_denied(None, None, reason, &target);
                return Err(error);
            }
        };

        let required = self.required_permissions(operation);
        if let Some(denied) = required
            .iter()
            .find(|permission| !self.allow(&context, permission))
        {
            tracing::warn!(
                subject = %context.subject,
                method = %context.method,
                permission = %denied,
                target = %target,
                "MCP access denied"
            );
            self.record_denied(
                Some(&context.subject),
                Some(context.method),
                "mcp_permission_denied",
                &target,
            );
            return Err(ApiError::forbidden(
                "The authenticated principal lacks the required MCP permission.",
            ));
        }

        self.auth.emit(
            AuditEvent::new(AuditAction::McpAccessAllowed, AuditOutcome::Success)
                .with_subject(&context.subject)
                .with_method(context.method)
                .with_target(&target),
        );
        Ok(())
    }
}
