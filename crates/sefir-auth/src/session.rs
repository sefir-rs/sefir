//! Opaque server-side sessions with CSRF tokens and secure cookie helpers.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use cookie::{Cookie, SameSite};
use http::HeaderMap;
use http::header;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::crypto::{constant_time_eq, random_token, sha256_token};
use crate::error::AuthError;

/// Default production cookie name (requires `Secure`, `Path=/`, no `Domain`).
pub const DEFAULT_SESSION_COOKIE: &str = "__Host-sefir_session";
/// Cookie name used by [`SessionConfig::for_local_development`].
pub const LOCAL_SESSION_COOKIE: &str = "sefir_session";

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const DEFAULT_ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(12 * 60 * 60);

/// A server-side session record.
///
/// The raw session token is never stored; the store is keyed by its SHA-256
/// hash. `csrf_hash` is the hash of the per-session CSRF token returned once
/// when the session is created.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Random session identifier safe to include in audit logs.
    pub id: String,
    /// Authenticated subject.
    pub subject: String,
    /// Roles granted at session creation.
    pub roles: Vec<String>,
    /// Scopes granted at session creation.
    pub scopes: Vec<String>,
    /// Creation time as Unix seconds.
    pub created_at: u64,
    /// Last successful use as Unix seconds.
    pub last_seen_at: u64,
    /// Sliding idle deadline as Unix seconds.
    pub idle_expires_at: u64,
    /// Hard deadline as Unix seconds.
    pub absolute_expires_at: u64,
    /// Hash of the CSRF token bound to this session.
    pub csrf_hash: String,
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionRecord")
            .field("id", &self.id)
            .field("subject", &self.subject)
            .field("roles", &self.roles)
            .field("scopes", &self.scopes)
            .field("created_at", &self.created_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .field("csrf_hash", &"[REDACTED]")
            .finish()
    }
}

/// Newly created session credentials. The raw tokens are shown only here.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedSession {
    /// Raw session token to place in the session cookie.
    pub session_token: String,
    /// Raw CSRF token to return to the client (never stored in clear).
    pub csrf_token: String,
    /// Stored session record.
    pub record: SessionRecord,
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedSession")
            .field("session_token", &"[REDACTED]")
            .field("csrf_token", &"[REDACTED]")
            .field("record", &self.record)
            .finish()
    }
}

/// Backing store for sessions.
///
/// Implementations may be database-backed; all methods receive the hashed
/// session token as key. Failed operations should return [`AuthError::Store`].
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Inserts a new session record under `token_hash`.
    async fn insert(&self, token_hash: &str, record: SessionRecord) -> Result<(), AuthError>;
    /// Returns a session by token hash.
    async fn get(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError>;
    /// Updates last-seen and idle expiry for a session.
    async fn touch(
        &self,
        token_hash: &str,
        last_seen_at: u64,
        idle_expires_at: u64,
    ) -> Result<(), AuthError>;
    /// Deletes a session; returns whether it existed.
    async fn delete(&self, token_hash: &str) -> Result<bool, AuthError>;
    /// Deletes the session whose record has `id` (the public session
    /// identifier). Used to revoke sessions linked to a refresh-token family.
    /// Returns whether a session was removed.
    async fn delete_by_id(&self, id: &str) -> Result<bool, AuthError>;
    /// Returns a snapshot of stored session records (for admin/audit views;
    /// contains no raw tokens).
    async fn list(&self) -> Result<Vec<SessionRecord>, AuthError>;
}

/// In-memory session store for examples, tests, and single-process services.
///
/// Sessions are lost on restart and not shared between instances.
#[derive(Debug, Default)]
pub struct MemorySessionStore {
    sessions: RwLock<HashMap<String, SessionRecord>>,
}

impl MemorySessionStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored sessions.
    pub async fn len(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Returns `true` when no sessions are stored.
    pub async fn is_empty(&self) -> bool {
        self.sessions.read().await.is_empty()
    }
}

#[async_trait]
impl SessionStore for MemorySessionStore {
    async fn insert(&self, token_hash: &str, record: SessionRecord) -> Result<(), AuthError> {
        self.sessions
            .write()
            .await
            .insert(token_hash.to_owned(), record);
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        Ok(self.sessions.read().await.get(token_hash).cloned())
    }

    async fn touch(
        &self,
        token_hash: &str,
        last_seen_at: u64,
        idle_expires_at: u64,
    ) -> Result<(), AuthError> {
        if let Some(record) = self.sessions.write().await.get_mut(token_hash) {
            record.last_seen_at = last_seen_at;
            record.idle_expires_at = idle_expires_at;
        }
        Ok(())
    }

    async fn delete(&self, token_hash: &str) -> Result<bool, AuthError> {
        Ok(self.sessions.write().await.remove(token_hash).is_some())
    }

    async fn delete_by_id(&self, id: &str) -> Result<bool, AuthError> {
        let mut sessions = self.sessions.write().await;
        let Some(token_hash) = sessions
            .iter()
            .find_map(|(hash, record)| (record.id == id).then(|| hash.clone()))
        else {
            return Ok(false);
        };
        Ok(sessions.remove(&token_hash).is_some())
    }

    async fn list(&self) -> Result<Vec<SessionRecord>, AuthError> {
        Ok(self.sessions.read().await.values().cloned().collect())
    }
}

/// Session cookie and lifetime configuration.
///
/// Defaults follow production cookie practice: name `__Host-sefir_session`,
/// `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax`, no `Domain`, 30-minute idle
/// timeout and 12-hour absolute timeout.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Cookie name. Names starting with `__Host-` require secure cookies.
    pub cookie_name: String,
    /// Adds the `Secure` attribute. Required for `__Host-` names and
    /// `SameSite=None`.
    pub cookie_secure: bool,
    /// `SameSite` attribute for the session cookie.
    pub cookie_same_site: SameSite,
    /// Sliding idle timeout. Defaults to 30 minutes.
    pub idle_timeout: Duration,
    /// Absolute session lifetime. Defaults to 12 hours.
    pub absolute_timeout: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            cookie_name: DEFAULT_SESSION_COOKIE.to_owned(),
            cookie_secure: true,
            cookie_same_site: SameSite::Lax,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            absolute_timeout: DEFAULT_ABSOLUTE_TIMEOUT,
        }
    }
}

impl SessionConfig {
    /// Returns a configuration suitable only for local HTTP development and
    /// tests: cookie name `sefir_session`, `Secure` disabled, `SameSite=Lax`.
    ///
    /// Never use this configuration on an HTTPS production deployment; a
    /// non-`__Host-`, non-`Secure` cookie can be overwritten by a sibling
    /// subdomain or sent over plain HTTP.
    #[must_use]
    pub fn for_local_development() -> Self {
        Self {
            cookie_name: LOCAL_SESSION_COOKIE.to_owned(),
            cookie_secure: false,
            ..Self::default()
        }
    }

    fn validate(&self) -> Result<(), AuthError> {
        if self.cookie_name.is_empty()
            || !self
                .cookie_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(AuthError::Config(
                "session cookie name must contain only ASCII letters, digits, '-' or '_'"
                    .to_owned(),
            ));
        }
        if self.cookie_name.starts_with("__Host-") && !self.cookie_secure {
            return Err(AuthError::Config(
                "__Host- session cookies require cookie_secure = true".to_owned(),
            ));
        }
        if self.cookie_same_site == SameSite::None && !self.cookie_secure {
            return Err(AuthError::Config(
                "SameSite=None session cookies require cookie_secure = true".to_owned(),
            ));
        }
        if self.idle_timeout.is_zero() || self.absolute_timeout.is_zero() {
            return Err(AuthError::Config(
                "session timeouts must be positive".to_owned(),
            ));
        }
        if self.idle_timeout > self.absolute_timeout {
            return Err(AuthError::Config(
                "session idle_timeout cannot exceed absolute_timeout".to_owned(),
            ));
        }
        if self.absolute_timeout.as_secs() > i64::MAX as u64 {
            return Err(AuthError::Config(
                "session absolute_timeout is too large".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Creates, loads, and revokes opaque sessions.
///
/// Clones share the same store and configuration. Register the manager inside
/// an [`crate::AuthService`] (and the service on the application state) to use
/// the `AuthUser` extractor.
#[derive(Clone)]
pub struct SessionManager {
    store: Arc<dyn SessionStore>,
    config: Arc<SessionConfig>,
}

impl fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionManager")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SessionManager {
    /// Creates a manager from a store and validated configuration.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid cookie name, insecure
    /// `__Host-` or `SameSite=None` cookie, zero timeouts, or idle timeout
    /// greater than the absolute timeout.
    pub fn new(store: Arc<dyn SessionStore>, config: SessionConfig) -> Result<Self, AuthError> {
        config.validate()?;
        Ok(Self {
            store,
            config: Arc::new(config),
        })
    }

    /// Creates a manager backed by a new [`MemorySessionStore`].
    ///
    /// # Errors
    ///
    /// Returns a configuration error under the same conditions as
    /// [`SessionManager::new`].
    pub fn in_memory(config: SessionConfig) -> Result<Self, AuthError> {
        Self::new(Arc::new(MemorySessionStore::new()), config)
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Creates a session using the current system time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] if randomness fails or [`AuthError::Store`]
    /// if the store rejects the insert.
    pub async fn create(
        &self,
        subject: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
    ) -> Result<IssuedSession, AuthError> {
        self.create_at(SystemTime::now(), subject, roles, scopes)
            .await
    }

    /// Creates a session at an explicit time (useful for tests and expiry
    /// simulation).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] if randomness fails or [`AuthError::Store`]
    /// if the store rejects the insert.
    pub async fn create_at(
        &self,
        now: SystemTime,
        subject: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
    ) -> Result<IssuedSession, AuthError> {
        let session_token = random_token(32)?;
        let csrf_token = random_token(32)?;
        let token_hash = sha256_token(session_token.as_bytes());
        let now_secs = unix_secs(now);
        let idle_secs = self.config.idle_timeout.as_secs();
        let absolute_secs = self.config.absolute_timeout.as_secs();
        let absolute_expires_at = now_secs.saturating_add(absolute_secs);
        let idle_expires_at = now_secs.saturating_add(idle_secs).min(absolute_expires_at);
        let record = SessionRecord {
            id: random_token(12)?,
            subject: subject.into(),
            roles,
            scopes,
            created_at: now_secs,
            last_seen_at: now_secs,
            idle_expires_at,
            absolute_expires_at,
            csrf_hash: sha256_token(csrf_token.as_bytes()),
        };
        self.store.insert(&token_hash, record.clone()).await?;
        Ok(IssuedSession {
            session_token,
            csrf_token,
            record,
        })
    }

    /// Loads a session token using the current system time.
    ///
    /// Expired sessions are deleted and treated as absent.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn authenticate(&self, token: &str) -> Result<Option<SessionRecord>, AuthError> {
        self.authenticate_at(token, SystemTime::now()).await
    }

    /// Loads a session token at an explicit time. Valid sessions slide their
    /// idle deadline forward, capped by the absolute deadline.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn authenticate_at(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<SessionRecord>, AuthError> {
        if token.is_empty() || token.len() > 512 {
            return Ok(None);
        }
        let token_hash = sha256_token(token.as_bytes());
        let Some(mut record) = self.store.get(&token_hash).await? else {
            return Ok(None);
        };
        let now_secs = unix_secs(now);
        if now_secs >= record.absolute_expires_at || now_secs >= record.idle_expires_at {
            let _ = self.store.delete(&token_hash).await;
            return Ok(None);
        }

        let next_idle = now_secs
            .saturating_add(self.config.idle_timeout.as_secs())
            .min(record.absolute_expires_at);
        self.store.touch(&token_hash, now_secs, next_idle).await?;
        record.last_seen_at = now_secs;
        record.idle_expires_at = next_idle;
        Ok(Some(record))
    }

    /// Revokes a session token. Returns whether a session existed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn revoke(&self, token: &str) -> Result<bool, AuthError> {
        if token.is_empty() || token.len() > 512 {
            return Ok(false);
        }
        let token_hash = sha256_token(token.as_bytes());
        self.store.delete(&token_hash).await
    }

    /// Lists stored session records (for admin views). Expired sessions may
    /// still be present until they are authenticated or revoked; callers
    /// should check the expiry fields against the current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn list(&self) -> Result<Vec<SessionRecord>, AuthError> {
        self.store.list().await
    }

    /// Revokes a session by its public record id (for example one linked to a
    /// refresh-token family). Returns whether a session was removed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn revoke_by_id(&self, id: &str) -> Result<bool, AuthError> {
        if id.is_empty() || id.len() > 128 {
            return Ok(false);
        }
        self.store.delete_by_id(id).await
    }

    /// Extracts the raw session token from all `Cookie` headers in `headers`.
    #[must_use]
    pub fn extract_token(&self, headers: &HeaderMap) -> Option<String> {
        for value in headers.get_all(header::COOKIE) {
            let Ok(value) = value.to_str() else {
                continue;
            };
            for parsed in Cookie::split_parse(value).flatten() {
                if parsed.name() == self.config.cookie_name {
                    return Some(parsed.value().to_owned());
                }
            }
        }
        None
    }

    /// Returns the `Set-Cookie` header value that installs the session cookie.
    ///
    /// The cookie is `HttpOnly`, `Path=/`, has no `Domain`, carries the
    /// configured `Secure` and `SameSite` attributes, and uses an `Max-Age`
    /// equal to the absolute session timeout.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] if the cookie cannot be serialized.
    pub fn set_cookie_header(&self, session_token: &str) -> Result<String, AuthError> {
        if session_token.is_empty()
            || !session_token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(AuthError::Config(
                "session token is not a valid cookie value".to_owned(),
            ));
        }
        let max_age = i64::try_from(self.config.absolute_timeout.as_secs())
            .map_err(|_| AuthError::Config("cookie max-age overflow".to_owned()))?;
        let cookie = Cookie::build((self.config.cookie_name.as_str(), session_token))
            .path("/")
            .http_only(true)
            .secure(self.config.cookie_secure)
            .same_site(self.config.cookie_same_site)
            .max_age(cookie::time::Duration::seconds(max_age))
            .build();
        Ok(cookie.to_string())
    }

    /// Returns the `Set-Cookie` header value that clears the session cookie.
    #[must_use]
    pub fn clear_cookie_header(&self) -> String {
        Cookie::build((self.config.cookie_name.as_str(), ""))
            .path("/")
            .http_only(true)
            .secure(self.config.cookie_secure)
            .same_site(self.config.cookie_same_site)
            .max_age(cookie::time::Duration::ZERO)
            .build()
            .to_string()
    }

    /// Compares a presented CSRF token with the hash bound to `record` in
    /// constant time.
    #[must_use]
    pub fn verify_csrf(&self, record: &SessionRecord, presented: &str) -> bool {
        if presented.is_empty() || presented.len() > 512 {
            return false;
        }
        let computed = sha256_token(presented.as_bytes());
        constant_time_eq(computed.as_bytes(), record.csrf_hash.as_bytes())
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn config_for_tests() -> SessionConfig {
        SessionConfig {
            idle_timeout: Duration::from_secs(60),
            absolute_timeout: Duration::from_secs(300),
            ..SessionConfig::for_local_development()
        }
    }

    #[test]
    fn production_cookie_defaults_are_hardened() {
        let config = SessionConfig::default();
        assert_eq!(config.cookie_name, "__Host-sefir_session");
        assert!(config.cookie_secure);
        assert_eq!(config.cookie_same_site, SameSite::Lax);
        assert_eq!(config.idle_timeout, Duration::from_secs(1800));
        assert_eq!(config.absolute_timeout, Duration::from_secs(12 * 3600));
    }

    #[test]
    fn insecure_or_malformed_cookie_config_is_rejected() {
        let insecure_host = SessionConfig {
            cookie_secure: false,
            cookie_name: "__Host-session".to_owned(),
            ..SessionConfig::default()
        };
        assert!(matches!(
            SessionManager::new(Arc::new(MemorySessionStore::new()), insecure_host),
            Err(AuthError::Config(_))
        ));

        let none_without_secure = SessionConfig {
            cookie_secure: false,
            cookie_same_site: SameSite::None,
            cookie_name: "session".to_owned(),
            ..SessionConfig::default()
        };
        assert!(matches!(
            SessionManager::new(Arc::new(MemorySessionStore::new()), none_without_secure),
            Err(AuthError::Config(_))
        ));

        let bad_name = SessionConfig {
            cookie_name: "bad name;".to_owned(),
            ..SessionConfig::default()
        };
        assert!(matches!(
            SessionManager::new(Arc::new(MemorySessionStore::new()), bad_name),
            Err(AuthError::Config(_))
        ));

        let idle_over_absolute = SessionConfig {
            idle_timeout: Duration::from_secs(600),
            absolute_timeout: Duration::from_secs(60),
            ..config_for_tests()
        };
        assert!(matches!(
            SessionManager::new(Arc::new(MemorySessionStore::new()), idle_over_absolute),
            Err(AuthError::Config(_))
        ));
    }

    #[tokio::test]
    async fn creates_authenticates_slides_idle_and_expires_at_absolute_cap() {
        let manager = SessionManager::in_memory(config_for_tests()).expect("valid config");
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let issued = manager
            .create_at(
                start,
                "user-1",
                vec!["member".to_owned()],
                vec!["todos:read".to_owned()],
            )
            .await
            .expect("session created");

        assert_eq!(issued.session_token.len(), 43);
        assert_eq!(issued.csrf_token.len(), 43);
        assert_ne!(issued.session_token, issued.csrf_token);
        let debug = format!("{issued:?}");
        assert!(!debug.contains(&issued.session_token));
        assert!(!debug.contains(&issued.csrf_token));
        assert!(!format!("{issued:?}").is_empty());

        // First use at +50s slides idle from +60 to +110, capped by absolute +300.
        let loaded = manager
            .authenticate_at(&issued.session_token, start + Duration::from_secs(50))
            .await
            .expect("lookup")
            .expect("valid session");
        assert_eq!(loaded.subject, "user-1");
        assert_eq!(loaded.last_seen_at, 1_700_000_050);
        assert_eq!(loaded.idle_expires_at, 1_700_000_110);

        // At +120s (idle expired at +110) the session is refused and removed.
        assert!(
            manager
                .authenticate_at(&issued.session_token, start + Duration::from_secs(120))
                .await
                .expect("lookup")
                .is_none()
        );

        let second = manager
            .create_at(start, "user-2", vec![], vec![])
            .await
            .expect("session created");
        // Keep the session active with requests every 50s, then verify that
        // the sliding idle deadline never exceeds the absolute +300s cap.
        let mut capped = None;
        for offset in [50_u64, 100, 150, 200, 250] {
            capped = Some(
                manager
                    .authenticate_at(&second.session_token, start + Duration::from_secs(offset))
                    .await
                    .expect("lookup")
                    .expect("valid session"),
            );
        }
        let capped = capped.expect("session stayed active");
        assert_eq!(capped.absolute_expires_at, 1_700_000_300);
        assert_eq!(capped.idle_expires_at, 1_700_000_300);
        // At +300s the absolute deadline ends the session.
        assert!(
            manager
                .authenticate_at(&second.session_token, start + Duration::from_secs(300))
                .await
                .expect("lookup")
                .is_none()
        );
    }

    #[tokio::test]
    async fn csrf_tokens_are_bound_to_the_session_and_compared_constant_time() {
        let manager = SessionManager::in_memory(config_for_tests()).expect("valid config");
        let issued = manager
            .create("user-1", vec![], vec![])
            .await
            .expect("session created");
        let other = manager
            .create("user-1", vec![], vec![])
            .await
            .expect("session created");

        assert!(manager.verify_csrf(&issued.record, &issued.csrf_token));
        assert!(!manager.verify_csrf(&issued.record, &other.csrf_token));
        assert!(!manager.verify_csrf(&issued.record, "wrong"));
        assert!(!manager.verify_csrf(&issued.record, ""));
    }

    #[tokio::test]
    async fn cookies_are_hardened_parsed_and_cleared() {
        let manager = SessionManager::in_memory(config_for_tests()).expect("valid config");
        let issued = manager
            .create("user-1", vec![], vec![])
            .await
            .expect("session created");

        let cookie = manager
            .set_cookie_header(&issued.session_token)
            .expect("cookie header");
        assert!(cookie.starts_with("sefir_session="));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Path=/"));
        assert!(cookie.contains("Max-Age=300"));
        assert!(!cookie.contains("Domain="));
        assert!(!cookie.contains("Secure"), "local dev config is not Secure");

        let production = SessionManager::in_memory(SessionConfig::default()).expect("config");
        let production_cookie = production
            .set_cookie_header(&issued.session_token)
            .expect("cookie header");
        assert!(production_cookie.starts_with("__Host-sefir_session="));
        assert!(production_cookie.contains("Secure"));
        assert!(production_cookie.contains("HttpOnly"));
        assert!(!production_cookie.contains("Domain="));

        let clear = manager.clear_cookie_header();
        assert!(clear.starts_with("sefir_session=;"));
        assert!(clear.contains("Max-Age=0"));

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!(
                "theme=dark; {}",
                cookie.split(';').next().unwrap()
            ))
            .expect("cookie header value"),
        );
        assert_eq!(
            manager.extract_token(&headers).as_deref(),
            Some(issued.session_token.as_str())
        );
    }

    #[tokio::test]
    async fn revoke_deletes_the_session() {
        let manager = SessionManager::in_memory(config_for_tests()).expect("valid config");
        let issued = manager
            .create("user-1", vec![], vec![])
            .await
            .expect("session created");

        assert!(manager.revoke(&issued.session_token).await.expect("revoke"));
        assert!(!manager.revoke(&issued.session_token).await.expect("revoke"));
        assert!(
            manager
                .authenticate(&issued.session_token)
                .await
                .expect("lookup")
                .is_none()
        );
    }
}
