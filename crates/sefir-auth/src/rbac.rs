//! Authentication context and role/permission helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// How a request was authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// An opaque session cookie with a CSRF token for unsafe methods.
    Session,
    /// A bearer JWT verified against pinned algorithms and a JWKS.
    Jwt,
    /// A bearer API key verified against a stored hash.
    ApiKey,
}

impl AuthMethod {
    /// Returns a stable lowercase name suitable for logs and audit events.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Jwt => "jwt",
            Self::ApiKey => "api_key",
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The authenticated principal and its granted roles and scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    /// Stable subject identifier (user id, service id, ...).
    pub subject: String,
    /// Role names granted to the principal, compared case-sensitively.
    pub roles: Vec<String>,
    /// OAuth-style scope names granted to the principal.
    pub scopes: Vec<String>,
    /// Authentication mechanism that produced this context.
    pub method: AuthMethod,
    /// Session identifier for cookie-authenticated requests.
    pub session_id: Option<String>,
}

impl AuthContext {
    /// Returns `true` when the principal has the exact role.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|candidate| candidate == role)
    }

    /// Returns `true` when the principal has at least one of the roles.
    #[must_use]
    pub fn has_any_role(&self, roles: &[&str]) -> bool {
        roles.iter().any(|role| self.has_role(role))
    }

    /// Returns `true` when the principal has the exact scope.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|candidate| candidate == scope)
    }

    /// Returns `true` when any of the principal's roles grants `permission` in
    /// `rbac`.
    #[must_use]
    pub fn has_permission(&self, rbac: &Rbac, permission: &str) -> bool {
        rbac.allows(&self.roles, permission)
    }
}

/// A simple role-to-permission map.
///
/// Matching is exact and case-sensitive. There are no wildcard roles or
/// implicit superuser names: every grant is explicit. Resource ownership and
/// other attribute checks remain application logic and should use
/// [`AuthContext::subject`] with explicit comparisons.
///
/// # Examples
///
/// ```
/// use sefir_auth::Rbac;
///
/// let rbac = Rbac::new()
///     .grant("member", "todos:read")
///     .grant("member", "todos:write")
///     .grant("admin", "users:manage");
///
/// assert!(rbac.allows(&["member".to_owned()], "todos:write"));
/// assert!(!rbac.allows(&["member".to_owned()], "users:manage"));
/// assert!(rbac.allows(&["admin".to_owned(), "member".to_owned()], "todos:read"));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rbac {
    grants: BTreeMap<String, BTreeSet<String>>,
}

impl Rbac {
    /// Creates an empty policy that denies every permission.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Grants `permission` to `role`.
    #[must_use]
    pub fn grant(mut self, role: impl Into<String>, permission: impl Into<String>) -> Self {
        self.grants
            .entry(role.into())
            .or_default()
            .insert(permission.into());
        self
    }

    /// Returns `true` when at least one of `roles` has been granted
    /// `permission`.
    #[must_use]
    pub fn allows(&self, roles: &[String], permission: &str) -> bool {
        roles.iter().any(|role| {
            self.grants
                .get(role)
                .is_some_and(|permissions| permissions.contains(permission))
        })
    }

    /// Returns the permissions granted to `role`, if any.
    #[must_use]
    pub fn permissions_for(&self, role: &str) -> Option<&BTreeSet<String>> {
        self.grants.get(role)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_are_exact_and_roles_combine_without_wildcards() {
        let rbac = Rbac::new()
            .grant("member", "todos:read")
            .grant("admin", "users:manage");

        assert!(rbac.allows(&["member".to_owned()], "todos:read"));
        assert!(!rbac.allows(&["Member".to_owned()], "todos:read"));
        assert!(!rbac.allows(&["member".to_owned()], "users:manage"));
        assert!(!rbac.allows(&["*".to_owned()], "todos:read"));
        assert!(rbac.allows(&["member".to_owned(), "admin".to_owned()], "users:manage"));
    }

    #[test]
    fn context_role_scope_and_permission_checks() {
        let context = AuthContext {
            subject: "user-1".to_owned(),
            roles: vec!["member".to_owned()],
            scopes: vec!["todos:read".to_owned()],
            method: AuthMethod::Session,
            session_id: Some("session-1".to_owned()),
        };
        let rbac = Rbac::new().grant("member", "todos:write");

        assert!(context.has_role("member"));
        assert!(context.has_any_role(&["admin", "member"]));
        assert!(context.has_scope("todos:read"));
        assert!(!context.has_scope("todos:write"));
        assert!(context.has_permission(&rbac, "todos:write"));
        assert!(!context.has_permission(&rbac, "users:manage"));
    }
}
