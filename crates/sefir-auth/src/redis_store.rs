//! Redis-backed implementations of the session, refresh-token, and API-key
//! stores for multi-instance deployments.
//!
//! Token/key hashes are the only credentials stored (never raw values). Each
//! session/refresh record is a Redis hash of scalar fields plus JSON-encoded
//! `roles`/`scopes` arrays; Lua scripts update scalar fields atomically across
//! instances without rewriting arrays. API-key records are opaque JSON strings
//! in one hash. Multi-key Lua scripts assume a single Redis primary/shared
//! slot. Expired records are rejected by the managers and removed when
//! encountered; operators should periodically clean stale hash/keys for large
//! deployments because these keys have no per-record TTL.

use std::collections::HashMap;
use std::fmt;

use async_trait::async_trait;
use redis::Script;
use redis::aio::ConnectionManager;

use crate::api_key::{ApiKeyRecord, ApiKeyStore};
use crate::error::AuthError;
use crate::refresh::{RefreshTokenRecord, RefreshTokenStore};
use crate::session::{SessionRecord, SessionStore};

const DEFAULT_PREFIX: &str = "sefir:auth";

fn store_error(error: redis::RedisError) -> AuthError {
    AuthError::Store(format!("Redis auth store error: {error}"))
}

async fn connect_manager(url: &str) -> Result<ConnectionManager, AuthError> {
    let client = redis::Client::open(url)
        .map_err(|error| AuthError::Config(format!("invalid Redis URL: {error}")))?;
    ConnectionManager::new(client)
        .await
        .map_err(|error| AuthError::Store(format!("Redis connection failed: {error}")))
}

async fn hgetall(
    conn: &mut ConnectionManager,
    key: &str,
) -> Result<HashMap<String, String>, AuthError> {
    let flat: Vec<String> = redis::cmd("HGETALL")
        .arg(key)
        .query_async(conn)
        .await
        .map_err(store_error)?;
    let mut map = HashMap::with_capacity(flat.len() / 2);
    for pair in flat.as_chunks::<2>().0 {
        map.insert(pair[0].clone(), pair[1].clone());
    }
    Ok(map)
}

fn required(map: &HashMap<String, String>, field: &str, kind: &str) -> Result<String, AuthError> {
    map.get(field)
        .cloned()
        .ok_or_else(|| AuthError::Store(format!("{kind} record is missing field `{field}`")))
}

fn required_u64(map: &HashMap<String, String>, field: &str, kind: &str) -> Result<u64, AuthError> {
    required(map, field, kind)?
        .parse::<u64>()
        .map_err(|_| AuthError::Store(format!("{kind} record field `{field}` is not an integer")))
}

fn optional_u64(
    map: &HashMap<String, String>,
    field: &str,
    kind: &str,
) -> Result<Option<u64>, AuthError> {
    map.get(field)
        .map(|value| {
            value.parse::<u64>().map_err(|_| {
                AuthError::Store(format!("{kind} record field `{field}` is not an integer"))
            })
        })
        .transpose()
}

fn string_list(value: &str, field: &str, kind: &str) -> Result<Vec<String>, AuthError> {
    serde_json::from_str(value)
        .map_err(|error| AuthError::Store(format!("{kind} record `{field}` is invalid: {error}")))
}

fn push_fields(args: &mut Vec<String>, fields: impl IntoIterator<Item = (String, String)>) {
    for (field, value) in fields {
        args.push(field);
        args.push(value);
    }
}

// ---------- Sessions ----------

const SESSION_INSERT: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
for i = 2, #ARGV, 2 do
  redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call('SADD', KEYS[2], KEYS[1])
redis.call('HSET', KEYS[3], ARGV[1], KEYS[1])
return 1
"#;

const SESSION_TOUCH: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HSET', KEYS[1], 'last_seen_at', ARGV[1], 'idle_expires_at', ARGV[2])
return 1
"#;

const SESSION_DELETE: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
local id = redis.call('HGET', KEYS[1], 'id')
redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[2], KEYS[1])
if id then redis.call('HDEL', KEYS[3], id) end
return 1
"#;

const SESSION_DELETE_BY_ID: &str = r#"
local record_key = redis.call('HGET', KEYS[2], ARGV[1])
if not record_key then return 0 end
redis.call('DEL', record_key)
redis.call('SREM', KEYS[1], record_key)
redis.call('HDEL', KEYS[2], ARGV[1])
return 1
"#;

/// Redis-backed [`SessionStore`].
///
/// Each session is a Redis hash `<prefix>:session:<token_hash>` plus sets for
/// listing and a public-id index for admin revocation; `touch` atomically
/// updates only the two timestamp fields, leaving JSON arrays untouched.
#[derive(Clone)]
pub struct RedisSessionStore {
    manager: ConnectionManager,
    prefix: String,
    insert_script: Script,
    touch_script: Script,
    delete_script: Script,
    delete_by_id_script: Script,
}

impl fmt::Debug for RedisSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisSessionStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisSessionStore {
    /// Connects to Redis and returns a session store using the default prefix.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid URL or
    /// [`AuthError::Store`] when the connection fails.
    pub async fn connect(url: &str) -> Result<Self, AuthError> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
            insert_script: Script::new(SESSION_INSERT),
            touch_script: Script::new(SESSION_TOUCH),
            delete_script: Script::new(SESSION_DELETE),
            delete_by_id_script: Script::new(SESSION_DELETE_BY_ID),
        }
    }

    /// Sets the Redis key prefix (defaults to `sefir:auth`).
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn record_key(&self, token_hash: &str) -> String {
        format!("{}:session:{token_hash}", self.prefix)
    }

    fn hashes_key(&self) -> String {
        format!("{}:session_hashes", self.prefix)
    }

    fn ids_key(&self) -> String {
        format!("{}:session_ids", self.prefix)
    }

    fn parse(map: &HashMap<String, String>) -> Result<Option<SessionRecord>, AuthError> {
        if map.is_empty() {
            return Ok(None);
        }
        Ok(Some(SessionRecord {
            id: required(map, "id", "session")?,
            subject: required(map, "subject", "session")?,
            roles: string_list(&required(map, "roles", "session")?, "roles", "session")?,
            scopes: string_list(&required(map, "scopes", "session")?, "scopes", "session")?,
            created_at: required_u64(map, "created_at", "session")?,
            last_seen_at: required_u64(map, "last_seen_at", "session")?,
            idle_expires_at: required_u64(map, "idle_expires_at", "session")?,
            absolute_expires_at: required_u64(map, "absolute_expires_at", "session")?,
            csrf_hash: required(map, "csrf_hash", "session")?,
        }))
    }
}

#[async_trait]
impl SessionStore for RedisSessionStore {
    async fn insert(&self, token_hash: &str, record: SessionRecord) -> Result<(), AuthError> {
        let roles = serde_json::to_string(&record.roles)
            .map_err(|error| AuthError::Store(format!("session roles encode failed: {error}")))?;
        let scopes = serde_json::to_string(&record.scopes)
            .map_err(|error| AuthError::Store(format!("session scopes encode failed: {error}")))?;
        let mut fields = Vec::new();
        push_fields(
            &mut fields,
            [
                ("id".to_owned(), record.id.clone()),
                ("subject".to_owned(), record.subject),
                ("roles".to_owned(), roles),
                ("scopes".to_owned(), scopes),
                ("created_at".to_owned(), record.created_at.to_string()),
                ("last_seen_at".to_owned(), record.last_seen_at.to_string()),
                (
                    "idle_expires_at".to_owned(),
                    record.idle_expires_at.to_string(),
                ),
                (
                    "absolute_expires_at".to_owned(),
                    record.absolute_expires_at.to_string(),
                ),
                ("csrf_hash".to_owned(), record.csrf_hash),
            ],
        );
        let mut conn = self.manager.clone();
        let mut invocation = self.insert_script.prepare_invoke();
        invocation
            .key(self.record_key(token_hash))
            .key(self.hashes_key())
            .key(self.ids_key())
            .arg(&record.id);
        for value in &fields {
            invocation.arg(value);
        }
        let inserted: i64 = invocation
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        if inserted == 0 {
            return Err(AuthError::Store(
                "session token hash already exists".to_owned(),
            ));
        }
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let map = hgetall(&mut conn, &self.record_key(token_hash)).await?;
        Self::parse(&map)
    }

    async fn touch(
        &self,
        token_hash: &str,
        last_seen_at: u64,
        idle_expires_at: u64,
    ) -> Result<(), AuthError> {
        let mut conn = self.manager.clone();
        let _: i64 = self
            .touch_script
            .key(self.record_key(token_hash))
            .arg(last_seen_at)
            .arg(idle_expires_at)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn delete(&self, token_hash: &str) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = self
            .delete_script
            .key(self.record_key(token_hash))
            .key(self.hashes_key())
            .key(self.ids_key())
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(removed == 1)
    }

    async fn delete_by_id(&self, id: &str) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = self
            .delete_by_id_script
            .key(self.hashes_key())
            .key(self.ids_key())
            .arg(id)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(removed == 1)
    }

    async fn list(&self) -> Result<Vec<SessionRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let hashes: Vec<String> = redis::cmd("SMEMBERS")
            .arg(self.hashes_key())
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        let mut sessions = Vec::with_capacity(hashes.len());
        for key in hashes {
            let map = hgetall(&mut conn, &key).await?;
            if let Some(record) = Self::parse(&map)? {
                sessions.push(record);
            }
        }
        Ok(sessions)
    }
}

// ---------- Refresh tokens ----------

const REFRESH_INSERT: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
for i = 1, #ARGV, 2 do
  redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call('SADD', KEYS[2], KEYS[1])
redis.call('SADD', KEYS[3], KEYS[1])
return 1
"#;

const REFRESH_CONSUME: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'consumed_at') == 1 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'revoked_at') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'consumed_at', ARGV[1], 'replaced_by', ARGV[2])
return 1
"#;

const REFRESH_REVOKE: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'revoked_at') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'revoked_at', ARGV[1])
return 1
"#;

const REFRESH_REVOKE_FAMILY: &str = r#"
local children = redis.call('SMEMBERS', KEYS[1])
local changed = 0
for _, key in ipairs(children) do
  if redis.call('EXISTS', key) == 1 then
    if redis.call('HEXISTS', key, 'revoked_at') == 0 then
      redis.call('HSET', key, 'revoked_at', ARGV[1])
      changed = changed + 1
    end
  end
end
return changed
"#;

const REFRESH_FAMILY_SESSIONS: &str = r#"
local children = redis.call('SMEMBERS', KEYS[1])
local sessions = {}
for _, key in ipairs(children) do
  local session_id = redis.call('HGET', key, 'session_id')
  if session_id then table.insert(sessions, session_id) end
end
return sessions
"#;

/// Redis-backed [`RefreshTokenStore`].
///
/// Records are hashes `<prefix>:refresh_token:<token_hash>`; each family and
/// the list index are sets of record keys. Consume/reuse/revocation checks and
/// updates run atomically in Lua without rewriting JSON arrays.
#[derive(Clone)]
pub struct RedisRefreshTokenStore {
    manager: ConnectionManager,
    prefix: String,
    insert_script: Script,
    consume_script: Script,
    revoke_script: Script,
    revoke_family_script: Script,
    family_sessions_script: Script,
}

impl fmt::Debug for RedisRefreshTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisRefreshTokenStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisRefreshTokenStore {
    /// Connects to Redis and creates a refresh-token store.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] or [`AuthError::Store`] on URL/connection
    /// errors.
    pub async fn connect(url: &str) -> Result<Self, AuthError> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
            insert_script: Script::new(REFRESH_INSERT),
            consume_script: Script::new(REFRESH_CONSUME),
            revoke_script: Script::new(REFRESH_REVOKE),
            revoke_family_script: Script::new(REFRESH_REVOKE_FAMILY),
            family_sessions_script: Script::new(REFRESH_FAMILY_SESSIONS),
        }
    }

    /// Sets the Redis key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn record_key(&self, token_hash: &str) -> String {
        format!("{}:refresh_token:{token_hash}", self.prefix)
    }

    fn family_key(&self, family_id: &str) -> String {
        format!("{}:refresh_family:{family_id}", self.prefix)
    }

    fn hashes_key(&self) -> String {
        format!("{}:refresh_hashes", self.prefix)
    }

    fn parse(map: &HashMap<String, String>) -> Result<Option<RefreshTokenRecord>, AuthError> {
        if map.is_empty() {
            return Ok(None);
        }
        Ok(Some(RefreshTokenRecord {
            token_hash: required(map, "token_hash", "refresh token")?,
            family_id: required(map, "family_id", "refresh token")?,
            subject: required(map, "subject", "refresh token")?,
            roles: string_list(
                &required(map, "roles", "refresh token")?,
                "roles",
                "refresh token",
            )?,
            scopes: string_list(
                &required(map, "scopes", "refresh token")?,
                "scopes",
                "refresh token",
            )?,
            created_at: required_u64(map, "created_at", "refresh token")?,
            expires_at: required_u64(map, "expires_at", "refresh token")?,
            consumed_at: optional_u64(map, "consumed_at", "refresh token")?,
            replaced_by: map.get("replaced_by").cloned(),
            revoked_at: optional_u64(map, "revoked_at", "refresh token")?,
            session_id: map.get("session_id").cloned(),
        }))
    }
}

#[async_trait]
impl RefreshTokenStore for RedisRefreshTokenStore {
    async fn insert(&self, record: RefreshTokenRecord) -> Result<(), AuthError> {
        let roles = serde_json::to_string(&record.roles).map_err(|error| {
            AuthError::Store(format!("refresh token roles encode failed: {error}"))
        })?;
        let scopes = serde_json::to_string(&record.scopes).map_err(|error| {
            AuthError::Store(format!("refresh token scopes encode failed: {error}"))
        })?;
        let mut args = Vec::new();
        push_fields(
            &mut args,
            [
                ("token_hash".to_owned(), record.token_hash.clone()),
                ("family_id".to_owned(), record.family_id.clone()),
                ("subject".to_owned(), record.subject.clone()),
                ("roles".to_owned(), roles),
                ("scopes".to_owned(), scopes),
                ("created_at".to_owned(), record.created_at.to_string()),
                ("expires_at".to_owned(), record.expires_at.to_string()),
            ],
        );
        if let Some(consumed_at) = record.consumed_at {
            push_fields(
                &mut args,
                [("consumed_at".to_owned(), consumed_at.to_string())],
            );
        }
        if let Some(replaced_by) = &record.replaced_by {
            push_fields(&mut args, [("replaced_by".to_owned(), replaced_by.clone())]);
        }
        if let Some(revoked_at) = record.revoked_at {
            push_fields(
                &mut args,
                [("revoked_at".to_owned(), revoked_at.to_string())],
            );
        }
        if let Some(session_id) = &record.session_id {
            push_fields(&mut args, [("session_id".to_owned(), session_id.clone())]);
        }
        let record_key = self.record_key(&record.token_hash);
        let mut conn = self.manager.clone();
        let mut invocation = self.insert_script.prepare_invoke();
        invocation
            .key(record_key)
            .key(self.family_key(&record.family_id))
            .key(self.hashes_key());
        for value in &args {
            invocation.arg(value);
        }
        let inserted: i64 = invocation
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        if inserted == 0 {
            return Err(AuthError::Store(
                "refresh token hash already exists".to_owned(),
            ));
        }
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<RefreshTokenRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let map = hgetall(&mut conn, &self.record_key(token_hash)).await?;
        Self::parse(&map)
    }

    async fn consume(
        &self,
        token_hash: &str,
        consumed_at: u64,
        replaced_by: &str,
    ) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let consumed: i64 = self
            .consume_script
            .key(self.record_key(token_hash))
            .arg(consumed_at)
            .arg(replaced_by)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(consumed == 1)
    }

    async fn revoke_family(&self, family_id: &str, revoked_at: u64) -> Result<usize, AuthError> {
        let mut conn = self.manager.clone();
        let changed: i64 = self
            .revoke_family_script
            .key(self.family_key(family_id))
            .arg(revoked_at)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(changed).unwrap_or(0))
    }

    async fn revoke(&self, token_hash: &str, revoked_at: u64) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let changed: i64 = self
            .revoke_script
            .key(self.record_key(token_hash))
            .arg(revoked_at)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(changed == 1)
    }

    async fn family_session_ids(&self, family_id: &str) -> Result<Vec<String>, AuthError> {
        let mut conn = self.manager.clone();
        let mut ids: Vec<String> = self
            .family_sessions_script
            .key(self.family_key(family_id))
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    async fn list(&self) -> Result<Vec<RefreshTokenRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let hashes: Vec<String> = redis::cmd("SMEMBERS")
            .arg(self.hashes_key())
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        let mut records = Vec::with_capacity(hashes.len());
        for key in hashes {
            let map = hgetall(&mut conn, &key).await?;
            if let Some(record) = Self::parse(&map)? {
                records.push(record);
            }
        }
        Ok(records)
    }
}

// ---------- API keys ----------

/// Redis-backed [`ApiKeyStore`].
///
/// API-key records are opaque JSON strings in `<prefix>:api_keys` (field =
/// public key id, no raw key). Inserts use `HSETNX` so existing ids are never
/// overwritten.
#[derive(Clone)]
pub struct RedisApiKeyStore {
    manager: ConnectionManager,
    prefix: String,
}

impl fmt::Debug for RedisApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisApiKeyStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisApiKeyStore {
    /// Connects to Redis and creates an API-key store.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] or [`AuthError::Store`] on URL/connection
    /// errors.
    pub async fn connect(url: &str) -> Result<Self, AuthError> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
        }
    }

    /// Sets the Redis key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn keys_key(&self) -> String {
        format!("{}:api_keys", self.prefix)
    }
}

#[async_trait]
impl ApiKeyStore for RedisApiKeyStore {
    async fn insert(&self, record: ApiKeyRecord) -> Result<(), AuthError> {
        let encoded = serde_json::to_string(&record)
            .map_err(|error| AuthError::Store(format!("API key serialization failed: {error}")))?;
        let mut conn = self.manager.clone();
        let inserted: bool = redis::cmd("HSETNX")
            .arg(self.keys_key())
            .arg(&record.id)
            .arg(encoded)
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        if !inserted {
            return Err(AuthError::Store("API key id already exists".to_owned()));
        }
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<ApiKeyRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let raw: Option<String> = redis::cmd("HGET")
            .arg(self.keys_key())
            .arg(id)
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        raw.map(|json| {
            serde_json::from_str(&json)
                .map_err(|error| AuthError::Store(format!("API key decode failed: {error}")))
        })
        .transpose()
    }

    async fn delete(&self, id: &str) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = redis::cmd("HDEL")
            .arg(self.keys_key())
            .arg(id)
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(removed == 1)
    }

    async fn list(&self) -> Result<Vec<ApiKeyRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let raw: Vec<String> = redis::cmd("HVALS")
            .arg(self.keys_key())
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        raw.iter()
            .map(|json| {
                serde_json::from_str(json)
                    .map_err(|error| AuthError::Store(format!("API key decode failed: {error}")))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_record(id: &str) -> SessionRecord {
        SessionRecord {
            id: id.to_owned(),
            subject: "user-1".to_owned(),
            roles: vec!["member".to_owned()],
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            last_seen_at: 1_700_000_000,
            idle_expires_at: 1_700_001_800,
            absolute_expires_at: 1_700_043_200,
            csrf_hash: "csrf-hash".to_owned(),
        }
    }

    fn refresh_record(token_hash: &str, family_id: &str, session_id: &str) -> RefreshTokenRecord {
        RefreshTokenRecord {
            token_hash: token_hash.to_owned(),
            family_id: family_id.to_owned(),
            subject: "user-1".to_owned(),
            roles: Vec::new(),
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            consumed_at: None,
            replaced_by: None,
            revoked_at: None,
            session_id: Some(session_id.to_owned()),
        }
    }

    fn api_key_record(id: &str) -> ApiKeyRecord {
        ApiKeyRecord {
            id: id.to_owned(),
            key_hash: "hash".to_owned(),
            subject: "service-1".to_owned(),
            roles: vec!["viewer".to_owned()],
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            expires_at: None,
        }
    }

    #[tokio::test]
    #[ignore = "requires REDIS_URL pointing at a disposable Redis server"]
    async fn redis_stores_roundtrip_and_atomic_operations() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set for this test");
        let prefix = format!(
            "sefir:test:{}:{}",
            std::process::id(),
            crate::crypto::random_hex(4).expect("prefix")
        );

        // Sessions
        let sessions = RedisSessionStore::connect(&url)
            .await
            .expect("connect sessions")
            .with_prefix(&prefix);
        sessions
            .insert("hash-1", session_record("session-1"))
            .await
            .expect("insert session");
        assert!(
            sessions
                .insert("hash-1", session_record("session-x"))
                .await
                .is_err()
        );
        let loaded = sessions.get("hash-1").await.expect("get").expect("session");
        assert_eq!(loaded.id, "session-1");
        assert_eq!(loaded.roles, vec!["member".to_owned()]);
        sessions
            .touch("hash-1", 1_700_000_050, 1_700_001_850)
            .await
            .expect("touch");
        let touched = sessions.get("hash-1").await.expect("get").expect("session");
        assert_eq!(touched.last_seen_at, 1_700_000_050);
        assert_eq!(touched.idle_expires_at, 1_700_001_850);
        assert_eq!(touched.roles, vec!["member".to_owned()]);
        assert_eq!(sessions.list().await.expect("list").len(), 1);
        assert!(
            sessions
                .delete_by_id("session-1")
                .await
                .expect("delete by id")
        );
        assert!(sessions.get("hash-1").await.expect("get").is_none());
        assert!(!sessions.delete("hash-1").await.expect("delete missing"));

        // Refresh tokens
        let refresh = RedisRefreshTokenStore::connect(&url)
            .await
            .expect("connect refresh")
            .with_prefix(&prefix);
        refresh
            .insert(refresh_record("token-a", "family-1", "session-a"))
            .await
            .expect("insert refresh");
        refresh
            .insert(refresh_record("token-b", "family-1", "session-b"))
            .await
            .expect("insert refresh");
        assert!(
            refresh
                .consume("token-a", 1_700_000_030, "token-b")
                .await
                .expect("consume")
        );
        assert!(
            !refresh
                .consume("token-a", 1_700_000_040, "token-b")
                .await
                .expect("consume replay")
        );
        let consumed = refresh.get("token-a").await.expect("get").expect("record");
        assert_eq!(consumed.consumed_at, Some(1_700_000_030));
        assert_eq!(consumed.replaced_by.as_deref(), Some("token-b"));
        assert!(consumed.roles.is_empty());
        assert_eq!(consumed.scopes, vec!["todos:read".to_owned()]);
        let family_sessions = refresh
            .family_session_ids("family-1")
            .await
            .expect("family sessions");
        assert_eq!(
            family_sessions,
            vec!["session-a".to_owned(), "session-b".to_owned()]
        );
        assert_eq!(
            refresh
                .revoke_family("family-1", 1_700_000_060)
                .await
                .expect("revoke family"),
            2
        );
        let revoked = refresh.get("token-b").await.expect("get").expect("record");
        assert_eq!(revoked.revoked_at, Some(1_700_000_060));
        assert_eq!(refresh.list().await.expect("list").len(), 2);
        assert!(
            !refresh
                .revoke("token-b", 1_700_000_070)
                .await
                .expect("revoke")
        );
        assert!(
            !refresh
                .revoke("missing", 1_700_000_070)
                .await
                .expect("revoke missing")
        );

        // API keys
        let keys = RedisApiKeyStore::connect(&url)
            .await
            .expect("connect keys")
            .with_prefix(&prefix);
        keys.insert(api_key_record("key-1"))
            .await
            .expect("insert key");
        assert!(keys.insert(api_key_record("key-1")).await.is_err());
        let loaded = keys.get("key-1").await.expect("get").expect("key");
        assert_eq!(loaded.subject, "service-1");
        assert_eq!(keys.list().await.expect("list").len(), 1);
        assert!(keys.delete("key-1").await.expect("delete"));
        assert!(!keys.delete("key-1").await.expect("delete missing"));
        assert!(keys.list().await.expect("list").is_empty());
    }
}
