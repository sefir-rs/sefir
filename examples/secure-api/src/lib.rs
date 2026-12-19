//! Secure API example: sessions, CSRF, refresh rotation, RBAC, and ownership.
//!
//! This example is intentionally in-memory and uses local-development cookies
//! (`sefir_session`, not `Secure`). It demonstrates the intended flow:
//!
//! 1. `POST /auth/login` verifies the password (Argon2id + dummy verification)
//!    and starts an opaque session plus a rotating refresh token.
//! 2. The session cookie identifies the user. Unsafe methods additionally need
//!    the per-session CSRF token in `X-CSRF-Token`.
//! 3. An authenticated user can enroll TOTP MFA via `POST /auth/mfa/enroll`
//!    (secret, `otpauth://` URL, and recovery codes are returned once). After
//!    enrollment, `POST /auth/login` returns a single-use challenge instead of
//!    a session; `POST /auth/mfa/verify` accepts a TOTP or recovery code and
//!    then starts the session.
//! 4. `POST /auth/refresh` rotates the refresh token, creates a fresh session,
//!    and returns a new refresh token. Replaying a consumed refresh token
//!    revokes the whole token family.
//! 5. Todos are owned by their creator; non-owners get `404` so existence is
//!    not disclosed. `admin` can audit recent auth events.
//!
//! MFA secrets are sealed with `TotpSecretCipher` (XChaCha20-Poly1305, bound to
//! the account subject) using an ephemeral per-process key; a real deployment
//! must persist/load the key from a secret manager or KMS, plan key rotation
//! re-encryption, and require recent re-authentication before enrollment.
//!
//! Demo accounts (never use these passwords anywhere real):
//! `alice` / `alice-demo-password` (member), `bob` / `bob-demo-password`
//! (member), `viewer` / `viewer-demo-password` (viewer), `admin` /
//! `admin-demo-password` (admin).
#![allow(
    clippy::expect_used,
    reason = "demo app: startup configuration failures should abort"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::response::IntoResponse;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sefir::AuthError;
use sefir::prelude::*;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

const DEMO_HOST: &str = "127.0.0.1:3000";
const REFRESH_TTL_DAYS: u64 = 14;
const REAUTH_TTL_SECS: u64 = 300;

// The admin SPA is built from `admin/` (Vite + React + Tailwind + shadcn/ui
// style components) and embedded in the example binary so `cargo run` works
// without Node. Rebuild with `npm run build` inside `examples/secure-api/admin`.
const ADMIN_INDEX_HTML: &str = include_str!("../admin/dist/index.html");
const ADMIN_APP_JS: &[u8] = include_bytes!("../admin/dist/assets/app.js");
const ADMIN_APP_CSS: &[u8] = include_bytes!("../admin/dist/assets/app.css");
const ADMIN_ICON_SVG: &[u8] = include_bytes!("../admin/dist/assets/sefir-icon.svg");
const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
const ADMIN_ASSET_CACHE: &str = "public, max-age=31536000, immutable";

#[derive(Clone)]
struct UserRecord {
    subject: String,
    password_hash: String,
    roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Schema)]
struct Todo {
    id: Uuid,
    title: String,
    done: bool,
}

#[derive(Clone)]
struct StoredTodo {
    owner: String,
    todo: Todo,
}

#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    username: String,
    password: String,
}

#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RefreshInput {
    refresh_token: String,
}

#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
struct MfaVerifyInput {
    challenge: String,
    code: String,
}

#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
struct ReauthInput {
    password: String,
}

#[derive(Debug, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
struct ReauthVerifyInput {
    challenge: String,
    code: String,
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct CreateTodo {
    #[validate(length(min = 1, max = 140))]
    title: String,
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreateApiKeyInput {
    #[validate(length(min = 1, max = 80))]
    subject: String,
    roles: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
    expires_in_days: Option<u64>,
}

#[derive(Debug, Default, Deserialize, Schema)]
#[serde(default, deny_unknown_fields)]
struct AdminAuditQuery {
    action: Option<String>,
    outcome: Option<String>,
    subject: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

#[derive(Debug, Default, Deserialize, Schema)]
#[serde(default, deny_unknown_fields)]
struct AdminPageQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

impl AdminPageQuery {
    fn resolve(&self) -> (usize, usize) {
        let limit = self.limit.unwrap_or(100).clamp(1, 200);
        let offset = self.offset.unwrap_or(0);
        (limit, offset)
    }
}

fn paginate<T>(items: Vec<T>, query: &AdminPageQuery) -> Vec<T> {
    let (limit, offset) = query.resolve();
    items.into_iter().skip(offset).take(limit).collect()
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct AdminCreateUserInput {
    #[validate(length(min = 1, max = 32))]
    username: String,
    #[validate(length(min = 8, max = 256))]
    password: String,
    roles: Vec<String>,
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct AdminUpdateUserInput {
    roles: Vec<String>,
    #[validate(length(min = 8, max = 256))]
    password: Option<String>,
}

fn normalized_roles(roles: &[String]) -> ApiResult<Vec<String>> {
    if roles.is_empty() {
        return Err(ApiError::unprocessable_entity(
            "Select at least one role for the user.",
        ));
    }
    let mut normalized = Vec::new();
    for role in roles {
        let role = role.trim();
        if !matches!(role, "member" | "viewer" | "admin") {
            return Err(ApiError::unprocessable_entity(format!(
                "Role `{role}` is not available in this demo."
            )));
        }
        if !normalized.iter().any(|existing: &String| existing == role) {
            normalized.push(role.to_owned());
        }
    }
    Ok(normalized)
}

fn valid_username(username: &str) -> bool {
    !username.is_empty()
        && username.len() <= 32
        && username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
}

#[derive(Debug, Serialize, Schema)]
#[serde(rename_all = "camelCase")]
struct AdminSummary {
    users: usize,
    mfa_enrolled_users: usize,
    active_sessions: usize,
    total_sessions: usize,
    refresh_families: usize,
    active_refresh_tokens: usize,
    revoked_refresh_tokens: usize,
    api_keys: usize,
    audit_events: usize,
    todos: usize,
}

#[derive(Debug, Serialize, Schema)]
#[serde(rename_all = "camelCase")]
struct AdminUser {
    username: String,
    subject: String,
    roles: Vec<String>,
    mfa_enrolled: bool,
}

#[derive(Debug, Serialize, Schema)]
#[serde(rename_all = "camelCase")]
struct AdminSession {
    id: String,
    subject: String,
    roles: Vec<String>,
    scopes: Vec<String>,
    created_at: u64,
    last_seen_at: u64,
    idle_expires_at: u64,
    absolute_expires_at: u64,
    active: bool,
}

#[derive(Debug, Serialize, Schema)]
#[serde(rename_all = "camelCase")]
struct AdminRefreshFamily {
    family_id: String,
    subject: String,
    roles: Vec<String>,
    scopes: Vec<String>,
    token_count: usize,
    active_tokens: usize,
    revoked: bool,
    created_at: u64,
    expires_at: u64,
}

#[derive(Debug, Serialize, Schema)]
#[serde(rename_all = "camelCase")]
struct AdminApiKey {
    id: String,
    subject: String,
    roles: Vec<String>,
    scopes: Vec<String>,
    created_at: u64,
    expires_at: Option<u64>,
    active: bool,
}

#[derive(Debug, Serialize, Schema)]
#[serde(rename_all = "camelCase")]
struct CreatedApiKey {
    key: String,
    record: AdminApiKey,
}

#[derive(Debug, Serialize, Schema)]
#[serde(rename_all = "camelCase")]
struct AdminActionResponse {
    ok: bool,
    id: String,
}

#[derive(Clone)]
struct DemoState {
    users: Arc<RwLock<HashMap<String, UserRecord>>>,
    hasher: PasswordHasher,
    sessions: SessionManager,
    refresh: RefreshTokenManager,
    api_keys: ApiKeyManager,
    throttle: Arc<dyn LoginThrottle>,
    mfa_challenges: MfaChallengeService,
    mfa_factors: MfaFactorService,
    recent_auth: Arc<dyn RecentAuthStore>,
    audit: Arc<MemoryAuditSink>,
    rbac: Rbac,
    todos: Arc<RwLock<BTreeMap<Uuid, StoredTodo>>>,
}

impl DemoState {
    async fn throttle_check(&self, username: &str) -> ApiResult<LoginDecision> {
        self.throttle.check(username).await.map_err(|error| {
            tracing::error!(%error, "login throttle backend failed");
            ApiError::internal("Authentication is temporarily unavailable.")
        })
    }

    async fn throttle_failure(&self, username: &str) -> ApiResult<()> {
        self.throttle
            .record_failure(username)
            .await
            .map_err(|error| {
                tracing::error!(%error, "login throttle failure record failed");
                ApiError::internal("Authentication is temporarily unavailable.")
            })
    }

    async fn throttle_success(&self, username: &str) -> ApiResult<()> {
        self.throttle
            .record_success(username)
            .await
            .map_err(|error| {
                tracing::error!(%error, "login throttle success record failed");
                ApiError::internal("Authentication is temporarily unavailable.")
            })
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn admin_asset_response(
    content_type: &'static str,
    body: axum::body::Body,
    cache_control: &'static str,
) -> axum::response::Response {
    let mut response = axum::response::Response::new(body);
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn admin_index_response() -> axum::response::Response {
    let mut response = admin_asset_response(
        "text/html; charset=utf-8",
        axum::body::Body::from(ADMIN_INDEX_HTML),
        "no-store",
    );
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static(ADMIN_CSP),
    );
    response
}

fn admin_static_response(
    content_type: &'static str,
    bytes: &'static [u8],
) -> axum::response::Response {
    admin_asset_response(
        content_type,
        axum::body::Body::from(axum::body::Bytes::from_static(bytes)),
        ADMIN_ASSET_CACHE,
    )
}

#[get("/admin", hidden)]
async fn admin_index() -> axum::response::Response {
    admin_index_response()
}

#[get("/admin/", hidden)]
async fn admin_index_slash() -> axum::response::Response {
    admin_index_response()
}

#[get("/admin/assets/app.js", hidden)]
async fn admin_js() -> axum::response::Response {
    admin_static_response("text/javascript; charset=utf-8", ADMIN_APP_JS)
}

#[get("/admin/assets/app.css", hidden)]
async fn admin_css() -> axum::response::Response {
    admin_static_response("text/css; charset=utf-8", ADMIN_APP_CSS)
}

#[get("/admin/assets/sefir-icon.svg", hidden)]
async fn admin_icon() -> axum::response::Response {
    admin_static_response("image/svg+xml", ADMIN_ICON_SVG)
}

#[get("/admin/{*path}", hidden)]
async fn admin_spa_fallback(Path(path): Path<String>) -> axum::response::Response {
    if path.starts_with("assets/") {
        return ApiError::not_found("The requested admin asset does not exist.").into_response();
    }
    admin_index_response()
}

fn admin_api_key(record: ApiKeyRecord, now: u64) -> AdminApiKey {
    let active = record.expires_at.is_none_or(|expires_at| now < expires_at);
    AdminApiKey {
        id: record.id,
        subject: record.subject,
        roles: record.roles,
        scopes: record.scopes,
        created_at: record.created_at,
        expires_at: record.expires_at,
        active,
    }
}

fn cookie_response(
    sessions: &SessionManager,
    session_token: &str,
    body: serde_json::Value,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    let cookie = sessions
        .set_cookie_header(session_token)
        .map_err(ApiError::internal_from)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(ApiError::internal_from)?,
    );
    Ok((headers, Json(body)))
}

#[post(
    "/auth/login",
    tag = "auth",
    summary = "Log in and start a session + refresh family"
)]
async fn login(
    State(state): State<DemoState>,
    Json(input): Json<LoginInput>,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    // Per-account throttle: the same behavior applies to known and unknown
    // usernames because only the supplied identifier is counted.
    if matches!(
        state.throttle_check(&input.username).await?,
        LoginDecision::Throttled { .. }
    ) {
        state.audit.record(
            AuditEvent::new(AuditAction::LoginFailed, AuditOutcome::Denied)
                .with_reason("login_throttled"),
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_throttled",
            "Too many failed login attempts. Please try again later.",
        ));
    }

    let user = state.users.read().await.get(&input.username).cloned();
    let valid = state.hasher.verify_or_dummy(
        &input.password,
        user.as_ref().map(|record| record.password_hash.as_str()),
    );
    let Some(user) = user.filter(|_| valid) else {
        state.throttle_failure(&input.username).await?;
        state.audit.record(
            AuditEvent::new(AuditAction::LoginFailed, AuditOutcome::Failure)
                .with_reason("invalid_credentials"),
        );
        return Err(ApiError::unauthorized("Invalid username or password."));
    };

    // Accounts with MFA receive a single-use challenge instead of a session.
    // No cookie is set and the throttle is only cleared after the second
    // factor succeeds.
    if state
        .mfa_factors
        .is_enrolled(&user.subject)
        .await
        .map_err(ApiError::internal_from)?
    {
        let challenge = state
            .mfa_challenges
            .issue(&user.subject, user.roles.clone())
            .await
            .map_err(ApiError::internal_from)?;
        state.audit.record(
            AuditEvent::new(AuditAction::MfaChallengeIssued, AuditOutcome::Success)
                .with_subject(&user.subject),
        );
        return Ok((
            HeaderMap::new(),
            Json(serde_json::json!({
                "mfaRequired": true,
                "challenge": challenge.token,
                "expiresIn": challenge.expires_in_secs,
            })),
        ));
    }
    state.throttle_success(&input.username).await?;

    let issued = state
        .refresh
        .issue_with_session(&user.subject, user.roles.clone(), Vec::new())
        .await
        .map_err(ApiError::internal_from)?;
    state.audit.record(
        AuditEvent::new(AuditAction::LoginSucceeded, AuditOutcome::Success)
            .with_subject(&user.subject)
            .with_method(AuthMethod::Session),
    );

    cookie_response(
        &state.sessions,
        &issued.session.session_token,
        serde_json::json!({
            "subject": user.subject,
            "csrfToken": issued.session.csrf_token,
            "refreshToken": issued.refresh.token,
        }),
    )
}

#[post(
    "/auth/mfa/enroll",
    tag = "mfa",
    summary = "Enroll TOTP MFA and receive recovery codes once"
)]
async fn enroll_mfa(
    user: AuthUser,
    State(state): State<DemoState>,
) -> ApiResult<Json<serde_json::Value>> {
    require_recent_session(&state, &user).await?;
    let subject = user.subject().to_owned();
    if state
        .mfa_factors
        .is_enrolled(&subject)
        .await
        .map_err(ApiError::internal_from)?
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "mfa_already_enrolled",
            "MFA is already enabled for this account.",
        ));
    }
    let account_name = username_for_subject(&state, &subject).await;
    let enrollment = match state
        .mfa_factors
        .enroll(&subject, &account_name, SystemTime::now())
        .await
    {
        Ok(enrollment) => enrollment,
        Err(AuthError::Store(message)) if message.contains("already exists") => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "mfa_already_enrolled",
                "MFA is already enabled for this account.",
            ));
        }
        Err(error) => return Err(ApiError::internal_from(error)),
    };
    state.audit.record(
        AuditEvent::new(AuditAction::MfaEnrolled, AuditOutcome::Success)
            .with_subject(&subject)
            .with_method(user.method()),
    );
    Ok(Json(serde_json::json!({
        "secret": enrollment.secret_base32,
        "otpauthUrl": enrollment.otpauth_url,
        "recoveryCodes": enrollment.recovery_codes.codes(),
    })))
}

#[post(
    "/auth/mfa/verify",
    tag = "mfa",
    summary = "Verify a TOTP or recovery code and start a session"
)]
async fn verify_mfa(
    State(state): State<DemoState>,
    Json(input): Json<MfaVerifyInput>,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    // The challenge is consumed before verification, so a failed attempt
    // cannot be retried with the same challenge; the user must restart login.
    let Some(challenge) = state
        .mfa_challenges
        .consume(&input.challenge)
        .await
        .map_err(ApiError::internal_from)?
    else {
        state.audit.record(
            AuditEvent::new(AuditAction::MfaFailed, AuditOutcome::Denied)
                .with_reason("invalid_or_expired_challenge"),
        );
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "mfa_challenge_invalid",
            "MFA challenge is invalid or expired. Please sign in again.",
        ));
    };
    let subject = challenge.subject;
    let username = username_for_subject(&state, &subject).await;
    if matches!(
        state.throttle_check(&username).await?,
        LoginDecision::Throttled { .. }
    ) {
        state.audit.record(
            AuditEvent::new(AuditAction::MfaFailed, AuditOutcome::Denied)
                .with_subject(&subject)
                .with_reason("login_throttled"),
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_throttled",
            "Too many failed login attempts. Please try again later.",
        ));
    }

    let verified = verify_factor_code(&state, &subject, &input.code).await;

    if !verified {
        state.throttle_failure(&username).await?;
        state.audit.record(
            AuditEvent::new(AuditAction::MfaFailed, AuditOutcome::Failure)
                .with_subject(&subject)
                .with_reason("invalid_code"),
        );
        return Err(ApiError::unauthorized("Invalid authentication code."));
    }
    state.throttle_success(&username).await?;
    state.audit.record(
        AuditEvent::new(AuditAction::MfaVerified, AuditOutcome::Success).with_subject(&subject),
    );

    let issued = state
        .refresh
        .issue_with_session(&subject, challenge.roles.clone(), Vec::new())
        .await
        .map_err(ApiError::internal_from)?;
    state.audit.record(
        AuditEvent::new(AuditAction::LoginSucceeded, AuditOutcome::Success)
            .with_subject(&subject)
            .with_method(AuthMethod::Session),
    );
    cookie_response(
        &state.sessions,
        &issued.session.session_token,
        serde_json::json!({
            "subject": subject,
            "csrfToken": issued.session.csrf_token,
            "refreshToken": issued.refresh.token,
        }),
    )
}

async fn verify_factor_code(state: &DemoState, subject: &str, raw_code: &str) -> bool {
    state
        .mfa_factors
        .verify(subject, raw_code, SystemTime::now())
        .await
        .map(|verified| verified.is_some())
        .unwrap_or(false)
}

fn session_id_for_reauth(user: &AuthUser) -> ApiResult<String> {
    let context = user.context();
    if context.method != AuthMethod::Session {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "reauth_session_required",
            "Confirming your identity requires an active session.",
        ));
    }
    context.session_id.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "reauth_session_required",
            "Confirming your identity requires an active session.",
        )
    })
}

async fn require_recent_session(state: &DemoState, user: &AuthUser) -> ApiResult<()> {
    let session_id = session_id_for_reauth(user)?;
    if !state
        .recent_auth
        .is_fresh(&session_id)
        .await
        .map_err(ApiError::internal_from)?
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "reauthentication_required",
            "Confirm your password to continue.",
        ));
    }
    Ok(())
}

async fn require_recent_admin(state: &DemoState, user: &AuthUser) -> ApiResult<()> {
    user.require_role("admin")?;
    require_recent_session(state, user).await
}

async fn username_for_subject(state: &DemoState, subject: &str) -> String {
    state
        .users
        .read()
        .await
        .iter()
        .find_map(|(name, record)| (record.subject == subject).then(|| name.clone()))
        .unwrap_or_else(|| subject.to_owned())
}

async fn reauth_success_json(state: &DemoState, session_id: &str) -> ApiResult<serde_json::Value> {
    let expires_at = state
        .recent_auth
        .mark(session_id)
        .await
        .map_err(ApiError::internal_from)?;
    Ok(serde_json::json!({
        "reauthenticated": true,
        "expiresIn": REAUTH_TTL_SECS,
        "expiresAt": expires_at,
    }))
}

#[post(
    "/auth/reauthenticate",
    tag = "auth",
    summary = "Confirm the current password for sensitive admin actions"
)]
async fn reauthenticate(
    user: AuthUser,
    State(state): State<DemoState>,
    Json(input): Json<ReauthInput>,
) -> ApiResult<Json<serde_json::Value>> {
    let session_id = session_id_for_reauth(&user)?;
    let subject = user.subject().to_owned();
    let username = username_for_subject(&state, &subject).await;
    if matches!(
        state.throttle_check(&username).await?,
        LoginDecision::Throttled { .. }
    ) {
        state.audit.record(
            AuditEvent::new(AuditAction::ReauthenticationFailed, AuditOutcome::Denied)
                .with_subject(&subject)
                .with_reason("login_throttled"),
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_throttled",
            "Too many failed attempts. Please try again later.",
        ));
    }
    let record = state.users.read().await.get(&username).cloned();
    let valid = state.hasher.verify_or_dummy(
        &input.password,
        record.as_ref().map(|record| record.password_hash.as_str()),
    );
    if !valid {
        state.throttle_failure(&username).await?;
        state.audit.record(
            AuditEvent::new(AuditAction::ReauthenticationFailed, AuditOutcome::Failure)
                .with_subject(&subject)
                .with_reason("invalid_password"),
        );
        return Err(ApiError::unauthorized("Invalid password."));
    }

    if state
        .mfa_factors
        .is_enrolled(&subject)
        .await
        .map_err(ApiError::internal_from)?
    {
        let challenge = state
            .mfa_challenges
            .issue(&subject, user.context().roles.clone())
            .await
            .map_err(ApiError::internal_from)?;
        state.audit.record(
            AuditEvent::new(AuditAction::MfaChallengeIssued, AuditOutcome::Success)
                .with_subject(&subject)
                .with_reason("reauthentication"),
        );
        return Ok(Json(serde_json::json!({
            "mfaRequired": true,
            "challenge": challenge.token,
            "expiresIn": challenge.expires_in_secs,
        })));
    }

    state.throttle_success(&username).await?;
    let result = reauth_success_json(&state, &session_id).await?;
    state.audit.record(
        AuditEvent::new(AuditAction::Reauthenticated, AuditOutcome::Success)
            .with_subject(&subject)
            .with_method(user.method())
            .with_target(&session_id)
            .with_reason("password_reauthenticated"),
    );
    Ok(Json(result))
}

#[post(
    "/auth/reauthenticate/mfa",
    tag = "auth",
    summary = "Complete re-authentication with a TOTP or recovery code"
)]
async fn reauthenticate_mfa(
    user: AuthUser,
    State(state): State<DemoState>,
    Json(input): Json<ReauthVerifyInput>,
) -> ApiResult<Json<serde_json::Value>> {
    let session_id = session_id_for_reauth(&user)?;
    let subject = user.subject().to_owned();
    let username = username_for_subject(&state, &subject).await;
    if matches!(
        state.throttle_check(&username).await?,
        LoginDecision::Throttled { .. }
    ) {
        state.audit.record(
            AuditEvent::new(AuditAction::ReauthenticationFailed, AuditOutcome::Denied)
                .with_subject(&subject)
                .with_reason("login_throttled"),
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_throttled",
            "Too many failed attempts. Please try again later.",
        ));
    }
    let Some(challenge) = state
        .mfa_challenges
        .consume(&input.challenge)
        .await
        .map_err(ApiError::internal_from)?
    else {
        state.audit.record(
            AuditEvent::new(AuditAction::ReauthenticationFailed, AuditOutcome::Denied)
                .with_subject(&subject)
                .with_reason("invalid_reauthentication_challenge"),
        );
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "mfa_challenge_invalid",
            "Confirmation expired. Please start again.",
        ));
    };
    if challenge.subject != subject || !verify_factor_code(&state, &subject, &input.code).await {
        state.throttle_failure(&username).await?;
        state.audit.record(
            AuditEvent::new(AuditAction::ReauthenticationFailed, AuditOutcome::Failure)
                .with_subject(&subject)
                .with_reason("invalid_code"),
        );
        return Err(ApiError::unauthorized("Invalid authentication code."));
    }
    state.throttle_success(&username).await?;
    let result = reauth_success_json(&state, &session_id).await?;
    state.audit.record(
        AuditEvent::new(AuditAction::Reauthenticated, AuditOutcome::Success)
            .with_subject(&subject)
            .with_method(user.method())
            .with_target(&session_id)
            .with_reason("mfa_reauthenticated"),
    );
    Ok(Json(result))
}

#[post(
    "/auth/refresh",
    tag = "auth",
    summary = "Rotate a refresh token and start a new session"
)]
async fn refresh(
    State(state): State<DemoState>,
    Json(input): Json<RefreshInput>,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    match state
        .refresh
        .rotate_with_session(&input.refresh_token)
        .await
        .map_err(ApiError::internal_from)?
    {
        LinkedRefreshRotation::Rotated(tokens) => {
            let tokens = *tokens;
            let subject = tokens.refresh.record.subject.clone();
            state.audit.record(
                AuditEvent::new(AuditAction::RefreshRotated, AuditOutcome::Success)
                    .with_subject(&subject),
            );
            cookie_response(
                &state.sessions,
                &tokens.session.session_token,
                serde_json::json!({
                    "subject": subject,
                    "csrfToken": tokens.session.csrf_token,
                    "refreshToken": tokens.refresh.token,
                }),
            )
        }
        LinkedRefreshRotation::ReuseDetected => {
            // The manager has already revoked the refresh family and every
            // session linked to it.
            state.audit.record(
                AuditEvent::new(AuditAction::RefreshReuseDetected, AuditOutcome::Denied)
                    .with_reason("refresh_token_replay"),
            );
            Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "session_expired",
                "Session expired. Please sign in again.",
            ))
        }
        LinkedRefreshRotation::Invalid => {
            state.audit.record(
                AuditEvent::new(AuditAction::RefreshRejected, AuditOutcome::Failure)
                    .with_reason("invalid_refresh_token"),
            );
            Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "session_expired",
                "Session expired. Please sign in again.",
            ))
        }
    }
}

#[post("/auth/logout", tag = "auth", summary = "Revoke the current session")]
async fn logout(
    user: AuthUser,
    State(state): State<DemoState>,
    headers: HeaderMap,
) -> ApiResult<(HeaderMap, Json<serde_json::Value>)> {
    if let Some(session_id) = user.context().session_id.as_deref() {
        state
            .recent_auth
            .revoke(session_id)
            .await
            .map_err(ApiError::internal_from)?;
    }
    if let Some(token) = state.sessions.extract_token(&headers) {
        state
            .sessions
            .revoke(&token)
            .await
            .map_err(ApiError::internal_from)?;
    }
    state.audit.record(
        AuditEvent::new(AuditAction::Logout, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method()),
    );
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&state.sessions.clear_cookie_header())
            .map_err(ApiError::internal_from)?,
    );
    Ok((response_headers, Json(serde_json::json!({ "ok": true }))))
}

#[get("/me", tag = "auth", summary = "Current authenticated principal")]
async fn me(user: AuthUser) -> Json<serde_json::Value> {
    let context = user.context();
    Json(serde_json::json!({
        "subject": context.subject,
        "method": context.method.as_str(),
        "roles": context.roles,
        "hasSession": context.session_id.is_some(),
    }))
}

#[get("/todos", tag = "todos", summary = "List the caller's todos")]
async fn list_todos(user: AuthUser, State(state): State<DemoState>) -> ApiResult<Json<Vec<Todo>>> {
    user.require_permission(&state.rbac, "todos:read")?;
    let todos = state.todos.read().await;
    let items = todos
        .values()
        .filter(|stored| stored.owner == user.subject())
        .map(|stored| stored.todo.clone())
        .collect();
    Ok(Json(items))
}

#[post(
    "/todos",
    status = 201,
    tag = "todos",
    summary = "Create a todo owned by the caller"
)]
async fn create_todo(
    user: AuthUser,
    State(state): State<DemoState>,
    Validated(Json(input)): Validated<Json<CreateTodo>>,
) -> ApiResult<Json<Todo>> {
    user.require_permission(&state.rbac, "todos:write")?;
    let title = input.title.trim().to_owned();
    if title.is_empty() {
        return Err(ApiError::unprocessable_entity("Title must not be blank."));
    }
    let todo = Todo {
        id: Uuid::new_v4(),
        title,
        done: false,
    };
    state.todos.write().await.insert(
        todo.id,
        StoredTodo {
            owner: user.subject().to_owned(),
            todo: todo.clone(),
        },
    );
    Ok(Json(todo))
}

#[delete(
    "/todos/{id}",
    status = 204,
    tag = "todos",
    summary = "Delete a todo if the caller owns it (or is an admin)"
)]
async fn delete_todo(
    user: AuthUser,
    State(state): State<DemoState>,
    Path(id): Path<Uuid>,
) -> ApiResult<NoContent> {
    user.require_permission(&state.rbac, "todos:write")?;
    let mut todos = state.todos.write().await;
    let Some(stored) = todos.get(&id) else {
        return Err(ApiError::not_found("Todo not found."));
    };
    if stored.owner != user.subject() && !user.has_role("admin") {
        // Do not reveal that another user's todo exists.
        return Err(ApiError::not_found("Todo not found."));
    }
    todos.remove(&id);
    Ok(NoContent)
}

#[get(
    "/admin/summary",
    tag = "admin",
    summary = "Dashboard counts for the admin panel (admin only)"
)]
async fn admin_summary(
    user: AuthUser,
    State(state): State<DemoState>,
) -> ApiResult<Json<AdminSummary>> {
    user.require_role("admin")?;
    let now = unix_secs();
    let mfa_enrolled_users = state
        .mfa_factors
        .list()
        .await
        .map_err(ApiError::internal_from)?
        .len();
    let sessions = state
        .sessions
        .list()
        .await
        .map_err(ApiError::internal_from)?;
    let active_sessions = sessions
        .iter()
        .filter(|session| now < session.idle_expires_at && now < session.absolute_expires_at)
        .count();
    let refresh_tokens = state
        .refresh
        .list()
        .await
        .map_err(ApiError::internal_from)?;
    let refresh_families = refresh_tokens
        .iter()
        .map(|record| record.family_id.as_str())
        .collect::<BTreeSet<_>>()
        .len();
    let active_refresh_tokens = refresh_tokens
        .iter()
        .filter(|record| {
            record.revoked_at.is_none() && record.consumed_at.is_none() && now < record.expires_at
        })
        .count();
    let revoked_refresh_tokens = refresh_tokens
        .iter()
        .filter(|record| record.revoked_at.is_some())
        .count();
    let api_keys = state
        .api_keys
        .list()
        .await
        .map_err(ApiError::internal_from)?
        .len();
    let todos = state.todos.read().await.len();
    Ok(Json(AdminSummary {
        users: state.users.read().await.len(),
        mfa_enrolled_users,
        active_sessions,
        total_sessions: sessions.len(),
        refresh_families,
        active_refresh_tokens,
        revoked_refresh_tokens,
        api_keys,
        audit_events: state.audit.len(),
        todos,
    }))
}

#[get(
    "/admin/users",
    tag = "admin",
    summary = "List demo users with roles and MFA state (admin only)"
)]
async fn admin_users(
    user: AuthUser,
    State(state): State<DemoState>,
    Query(page): Query<AdminPageQuery>,
) -> ApiResult<Json<Vec<AdminUser>>> {
    user.require_role("admin")?;
    let enrolled: std::collections::HashSet<String> = state
        .mfa_factors
        .list()
        .await
        .map_err(ApiError::internal_from)?
        .into_iter()
        .map(|factor| factor.subject)
        .collect();
    let snapshot = state.users.read().await.clone();
    let mut users: Vec<AdminUser> = snapshot
        .iter()
        .map(|(username, record)| AdminUser {
            username: username.clone(),
            subject: record.subject.clone(),
            roles: record.roles.clone(),
            mfa_enrolled: enrolled.contains(&record.subject),
        })
        .collect();
    users.sort_by(|left, right| left.username.cmp(&right.username));
    Ok(Json(paginate(users, &page)))
}

#[post(
    "/admin/users",
    status = 201,
    tag = "admin",
    summary = "Create a local demo user (admin only)"
)]
async fn admin_create_user(
    user: AuthUser,
    State(state): State<DemoState>,
    Validated(Json(input)): Validated<Json<AdminCreateUserInput>>,
) -> ApiResult<Json<AdminUser>> {
    require_recent_admin(&state, &user).await?;
    let username = input.username.trim().to_ascii_lowercase();
    if !valid_username(&username) {
        return Err(ApiError::unprocessable_entity(
            "Username must be 1-32 lowercase letters, digits, '.', '_' or '-'.",
        ));
    }
    let roles = normalized_roles(&input.roles)?;
    let subject = format!("user-{username}");
    let password_hash = state
        .hasher
        .hash_password(&input.password)
        .map_err(ApiError::internal_from)?;
    let mut users = state.users.write().await;
    if users.contains_key(&username) || users.values().any(|record| record.subject == subject) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "user_exists",
            "An account with that username or subject already exists.",
        ));
    }
    users.insert(
        username.clone(),
        UserRecord {
            subject: subject.clone(),
            password_hash,
            roles: roles.clone(),
        },
    );
    drop(users);
    state.audit.record(
        AuditEvent::new(AuditAction::UserCreated, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method())
            .with_target(&username)
            .with_reason("admin_created_user"),
    );
    Ok(Json(AdminUser {
        username,
        subject,
        roles,
        mfa_enrolled: false,
    }))
}

#[patch(
    "/admin/users/{username}",
    tag = "admin",
    summary = "Update a local demo user's roles or password (admin only)"
)]
async fn admin_update_user(
    user: AuthUser,
    State(state): State<DemoState>,
    Path(username): Path<String>,
    Validated(Json(input)): Validated<Json<AdminUpdateUserInput>>,
) -> ApiResult<Json<AdminUser>> {
    require_recent_admin(&state, &user).await?;
    let roles = normalized_roles(&input.roles)?;
    let mut users = state.users.write().await;
    let current_subject = user.subject().to_owned();
    if let Some(record) = users.get(&username)
        && record.subject == current_subject
        && !roles.iter().any(|role| role == "admin")
    {
        return Err(ApiError::unprocessable_entity(
            "You cannot remove your own admin role.",
        ));
    }
    if users
        .get(&username)
        .is_some_and(|record| record.roles.iter().any(|role| role == "admin"))
        && !roles.iter().any(|role| role == "admin")
        && users
            .values()
            .filter(|record| record.roles.iter().any(|role| role == "admin"))
            .count()
            <= 1
    {
        return Err(ApiError::unprocessable_entity(
            "At least one admin account must remain.",
        ));
    }
    let password_hash = input
        .password
        .as_deref()
        .map(|password| state.hasher.hash_password(password))
        .transpose()
        .map_err(ApiError::internal_from)?;
    let Some(record) = users.get_mut(&username) else {
        return Err(ApiError::not_found("User not found."));
    };
    record.roles = roles.clone();
    if let Some(password_hash) = password_hash {
        record.password_hash = password_hash;
    }
    let subject = record.subject.clone();
    drop(users);
    let mfa_enrolled = state
        .mfa_factors
        .is_enrolled(&subject)
        .await
        .map_err(ApiError::internal_from)?;
    state.audit.record(
        AuditEvent::new(AuditAction::UserUpdated, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method())
            .with_target(&username)
            .with_reason("admin_updated_user"),
    );
    Ok(Json(AdminUser {
        username,
        subject,
        roles,
        mfa_enrolled,
    }))
}

#[delete(
    "/admin/users/{username}",
    tag = "admin",
    summary = "Delete a local demo user and revoke sessions (admin only)"
)]
async fn admin_delete_user(
    user: AuthUser,
    State(state): State<DemoState>,
    Path(username): Path<String>,
) -> ApiResult<Json<AdminActionResponse>> {
    require_recent_admin(&state, &user).await?;
    let mut users = state.users.write().await;
    let Some(record) = users.get(&username) else {
        return Err(ApiError::not_found("User not found."));
    };
    let subject = record.subject.clone();
    if subject == user.subject() {
        return Err(ApiError::unprocessable_entity(
            "You cannot delete your own account.",
        ));
    }
    if record.roles.iter().any(|role| role == "admin")
        && users
            .values()
            .filter(|candidate| candidate.roles.iter().any(|role| role == "admin"))
            .count()
            <= 1
    {
        return Err(ApiError::unprocessable_entity(
            "At least one admin account must remain.",
        ));
    }
    users.remove(&username);
    drop(users);
    for session in state
        .sessions
        .list()
        .await
        .map_err(ApiError::internal_from)?
    {
        if session.subject == subject {
            let _ = state.sessions.revoke_by_id(&session.id).await;
        }
    }
    let _ = state.mfa_factors.delete(&subject).await;
    state.audit.record(
        AuditEvent::new(AuditAction::UserDeleted, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method())
            .with_target(&username)
            .with_reason("admin_deleted_user"),
    );
    Ok(Json(AdminActionResponse {
        ok: true,
        id: username,
    }))
}

#[get(
    "/admin/sessions",
    tag = "admin",
    summary = "List active and expired sessions (admin only)"
)]
async fn admin_sessions(
    user: AuthUser,
    State(state): State<DemoState>,
    Query(page): Query<AdminPageQuery>,
) -> ApiResult<Json<Vec<AdminSession>>> {
    user.require_role("admin")?;
    let now = unix_secs();
    let mut sessions = state
        .sessions
        .list()
        .await
        .map_err(ApiError::internal_from)?
        .into_iter()
        .map(|record| AdminSession {
            active: now < record.idle_expires_at && now < record.absolute_expires_at,
            id: record.id,
            subject: record.subject,
            roles: record.roles,
            scopes: record.scopes,
            created_at: record.created_at,
            last_seen_at: record.last_seen_at,
            idle_expires_at: record.idle_expires_at,
            absolute_expires_at: record.absolute_expires_at,
        })
        .collect::<Vec<_>>();
    sessions.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(Json(paginate(sessions, &page)))
}

#[delete(
    "/admin/sessions/{id}",
    tag = "admin",
    summary = "Revoke a session by id (admin only)"
)]
async fn admin_revoke_session(
    user: AuthUser,
    State(state): State<DemoState>,
    Path(id): Path<String>,
) -> ApiResult<Json<AdminActionResponse>> {
    require_recent_admin(&state, &user).await?;
    let removed = state
        .sessions
        .revoke_by_id(&id)
        .await
        .map_err(ApiError::internal_from)?;
    if !removed {
        return Err(ApiError::not_found("Session not found."));
    }
    state.audit.record(
        AuditEvent::new(AuditAction::SessionRevoked, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method())
            .with_target(&id)
            .with_reason("admin_revoked_session"),
    );
    Ok(Json(AdminActionResponse { ok: true, id }))
}

#[get(
    "/admin/refresh-families",
    tag = "admin",
    summary = "List refresh-token families without token hashes (admin only)"
)]
async fn admin_refresh_families(
    user: AuthUser,
    State(state): State<DemoState>,
    Query(page): Query<AdminPageQuery>,
) -> ApiResult<Json<Vec<AdminRefreshFamily>>> {
    user.require_role("admin")?;
    let now = unix_secs();
    let records = state
        .refresh
        .list()
        .await
        .map_err(ApiError::internal_from)?;
    let mut families: BTreeMap<String, Vec<RefreshTokenRecord>> = BTreeMap::new();
    for record in records {
        families
            .entry(record.family_id.clone())
            .or_default()
            .push(record);
    }
    let mut result: Vec<AdminRefreshFamily> = families
        .into_iter()
        .map(|(family_id, records)| {
            let first = &records[0];
            let active_tokens = records
                .iter()
                .filter(|record| {
                    record.revoked_at.is_none()
                        && record.consumed_at.is_none()
                        && now < record.expires_at
                })
                .count();
            let revoked = records.iter().all(|record| record.revoked_at.is_some());
            let created_at = records
                .iter()
                .map(|record| record.created_at)
                .min()
                .unwrap_or_default();
            let expires_at = records
                .iter()
                .map(|record| record.expires_at)
                .max()
                .unwrap_or_default();
            AdminRefreshFamily {
                family_id,
                subject: first.subject.clone(),
                roles: first.roles.clone(),
                scopes: first.scopes.clone(),
                token_count: records.len(),
                active_tokens,
                revoked,
                created_at,
                expires_at,
            }
        })
        .collect();
    result.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| left.family_id.cmp(&right.family_id))
    });
    Ok(Json(paginate(result, &page)))
}

#[post(
    "/admin/refresh-families/{family_id}/revoke",
    tag = "admin",
    summary = "Revoke a refresh-token family and its linked sessions (admin only)"
)]
async fn admin_revoke_refresh_family(
    user: AuthUser,
    State(state): State<DemoState>,
    Path(family_id): Path<String>,
) -> ApiResult<Json<AdminActionResponse>> {
    require_recent_admin(&state, &user).await?;
    let exists = state
        .refresh
        .list()
        .await
        .map_err(ApiError::internal_from)?
        .iter()
        .any(|record| record.family_id == family_id);
    if !exists {
        return Err(ApiError::not_found("Refresh-token family not found."));
    }
    state
        .refresh
        .revoke_family(&family_id)
        .await
        .map_err(ApiError::internal_from)?;
    state.audit.record(
        AuditEvent::new(AuditAction::RefreshFamilyRevoked, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method())
            .with_target(&family_id)
            .with_reason("admin_revoked_refresh_family"),
    );
    Ok(Json(AdminActionResponse {
        ok: true,
        id: family_id,
    }))
}

#[get(
    "/admin/audit",
    tag = "admin",
    summary = "Filterable authentication audit events (admin only)"
)]
async fn admin_audit(
    user: AuthUser,
    State(state): State<DemoState>,
    Query(query): Query<AdminAuditQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    user.require_role("admin")?;
    let action = query
        .action
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let outcome = query
        .outcome
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let subject = query
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_ascii_lowercase);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let events = state.audit.events();
    let filtered: Vec<AuditEvent> = events
        .into_iter()
        .filter(|event| action.is_none_or(|value| event.action.as_str() == value))
        .filter(|event| {
            outcome.is_none_or(|value| {
                matches!(
                    (value, event.outcome),
                    ("success", AuditOutcome::Success)
                        | ("failure", AuditOutcome::Failure)
                        | ("denied", AuditOutcome::Denied)
                )
            })
        })
        .filter(|event| {
            subject.as_deref().is_none_or(|needle| {
                event
                    .subject
                    .as_deref()
                    .is_some_and(|value| value.to_ascii_lowercase().contains(needle))
            })
        })
        .collect();
    let page = filtered
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();
    let value = serde_json::to_value(&page).map_err(ApiError::internal_from)?;
    Ok(Json(value))
}

#[get(
    "/admin/api-keys",
    tag = "admin",
    summary = "List API key metadata without hashes or raw keys (admin only)"
)]
async fn admin_api_keys(
    user: AuthUser,
    State(state): State<DemoState>,
    Query(page): Query<AdminPageQuery>,
) -> ApiResult<Json<Vec<AdminApiKey>>> {
    user.require_role("admin")?;
    let now = unix_secs();
    let mut keys: Vec<AdminApiKey> = state
        .api_keys
        .list()
        .await
        .map_err(ApiError::internal_from)?
        .into_iter()
        .map(|record| admin_api_key(record, now))
        .collect();
    keys.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(Json(paginate(keys, &page)))
}

#[post(
    "/admin/api-keys",
    status = 201,
    tag = "admin",
    summary = "Issue an API key; the raw key is returned once (admin only)"
)]
async fn admin_create_api_key(
    user: AuthUser,
    State(state): State<DemoState>,
    Validated(Json(input)): Validated<Json<CreateApiKeyInput>>,
) -> ApiResult<Json<CreatedApiKey>> {
    require_recent_admin(&state, &user).await?;
    let subject = input.subject.trim();
    if subject.is_empty() {
        return Err(ApiError::unprocessable_entity(
            "API key subject must not be blank.",
        ));
    }
    if input.roles.is_empty() {
        return Err(ApiError::unprocessable_entity(
            "Select at least one role for the API key.",
        ));
    }
    let mut roles = Vec::new();
    for role in &input.roles {
        if !matches!(role.as_str(), "member" | "viewer" | "admin") {
            return Err(ApiError::unprocessable_entity(format!(
                "Role `{role}` is not available in this demo."
            )));
        }
        if !roles.contains(role) {
            roles.push(role.clone());
        }
    }
    if input.scopes.len() > 16 {
        return Err(ApiError::unprocessable_entity(
            "At most 16 scopes may be attached to an API key.",
        ));
    }
    let mut scopes = Vec::new();
    for scope in &input.scopes {
        let scope = scope.trim();
        if scope.is_empty()
            || scope.len() > 64
            || !scope
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'))
        {
            return Err(ApiError::unprocessable_entity(
                "Scopes must be 1–64 ASCII letters, digits, ':', '_' or '-'.",
            ));
        }
        if !scopes.iter().any(|existing| existing == scope) {
            scopes.push(scope.to_owned());
        }
    }
    let expires_at = match input.expires_in_days {
        Some(days) if !(1..=3650).contains(&days) => {
            return Err(ApiError::unprocessable_entity(
                "Expiry must be between 1 and 3650 days.",
            ));
        }
        Some(days) => Some(SystemTime::now() + Duration::from_secs(days * 24 * 60 * 60)),
        None => None,
    };
    let issued = state
        .api_keys
        .issue_at(
            SystemTime::now(),
            subject.to_owned(),
            roles,
            scopes,
            expires_at,
        )
        .await
        .map_err(ApiError::internal_from)?;
    let now = unix_secs();
    let key_id = issued.record.id.clone();
    let record = admin_api_key(issued.record, now);
    state.audit.record(
        AuditEvent::new(AuditAction::ApiKeyCreated, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method())
            .with_target(&key_id)
            .with_reason("admin_created_api_key"),
    );
    Ok(Json(CreatedApiKey {
        key: issued.key,
        record,
    }))
}

#[delete(
    "/admin/api-keys/{id}",
    tag = "admin",
    summary = "Revoke an API key by id (admin only)"
)]
async fn admin_revoke_api_key(
    user: AuthUser,
    State(state): State<DemoState>,
    Path(id): Path<String>,
) -> ApiResult<Json<AdminActionResponse>> {
    require_recent_admin(&state, &user).await?;
    let removed = state
        .api_keys
        .revoke(&id)
        .await
        .map_err(ApiError::internal_from)?;
    if !removed {
        return Err(ApiError::not_found("API key not found."));
    }
    state.audit.record(
        AuditEvent::new(AuditAction::ApiKeyRevoked, AuditOutcome::Success)
            .with_subject(user.subject())
            .with_method(user.method())
            .with_target(&id)
            .with_reason("admin_revoked_api_key"),
    );
    Ok(Json(AdminActionResponse { ok: true, id }))
}

fn build_users(hasher: &PasswordHasher) -> HashMap<String, UserRecord> {
    let mut users = HashMap::new();
    for (username, subject, password, roles) in [
        ("alice", "user-alice", "alice-demo-password", vec!["member"]),
        ("bob", "user-bob", "bob-demo-password", vec!["member"]),
        (
            "viewer",
            "user-viewer",
            "viewer-demo-password",
            vec!["viewer"],
        ),
        ("admin", "user-admin", "admin-demo-password", vec!["admin"]),
    ] {
        users.insert(
            username.to_owned(),
            UserRecord {
                subject: subject.to_owned(),
                password_hash: hasher
                    .hash_password(password)
                    .expect("demo password hashes"),
                roles: roles.into_iter().map(str::to_owned).collect(),
            },
        );
    }
    users
}

struct DemoStores {
    sessions: SessionManager,
    refresh: RefreshTokenManager,
    api_keys: ApiKeyManager,
    throttle: Arc<dyn LoginThrottle>,
    mfa_challenges: MfaChallengeService,
    recent_auth: Arc<dyn RecentAuthStore>,
}

fn build_demo_app(stores: DemoStores) -> App {
    let hasher = PasswordHasher::default();
    let users = build_users(&hasher);
    let audit = Arc::new(MemoryAuditSink::new());
    let mfa_protector: Arc<dyn TotpSecretProtector> =
        Arc::new(TotpSecretCipher::generate().expect("MFA secret cipher"));
    let mfa_factors = MfaFactorService::new(
        Arc::new(MemoryMfaFactorStore::new()),
        mfa_protector,
        TotpConfig::default(),
        "Sefir Secure API Example",
    )
    .expect("MFA factor service");
    let rbac = Rbac::new()
        .grant("member", "todos:read")
        .grant("member", "todos:write")
        .grant("viewer", "todos:read")
        .grant("admin", "todos:read")
        .grant("admin", "todos:write");

    let auth = AuthService::new()
        .with_sessions(stores.sessions.clone())
        .with_api_keys(stores.api_keys.clone())
        .with_audit_sink(audit.clone());

    let state = DemoState {
        users: Arc::new(RwLock::new(users)),
        hasher,
        sessions: stores.sessions,
        refresh: stores.refresh,
        api_keys: stores.api_keys,
        throttle: stores.throttle,
        mfa_challenges: stores.mfa_challenges,
        mfa_factors,
        recent_auth: stores.recent_auth,
        audit,
        rbac,
        todos: Arc::new(RwLock::new(BTreeMap::new())),
    };

    let security = Security::new()
        .allowed_hosts([DEMO_HOST, "localhost:3000"])
        .rate_limit(RateLimit::new(300, Duration::from_secs(60)));

    App::new()
        .security(security)
        .state(state)
        .auth(auth)
        .routes(routes![
            login,
            enroll_mfa,
            verify_mfa,
            reauthenticate,
            reauthenticate_mfa,
            refresh,
            logout,
            me,
            list_todos,
            create_todo,
            delete_todo,
            admin_summary,
            admin_users,
            admin_create_user,
            admin_update_user,
            admin_delete_user,
            admin_sessions,
            admin_revoke_session,
            admin_refresh_families,
            admin_revoke_refresh_family,
            admin_audit,
            admin_api_keys,
            admin_create_api_key,
            admin_revoke_api_key,
            admin_index,
            admin_index_slash,
            admin_js,
            admin_css,
            admin_icon,
            admin_spa_fallback,
        ])
        .openapi("Sefir Secure API Example", "0.4.0")
        .openapi_description(
            "Local demo of sessions, CSRF, MFA (TOTP + recovery codes), refresh rotation with reuse detection and linked-session revocation, admin panel APIs, API keys, RBAC, ownership checks, and audit events.",
        )
        .docs("/docs")
        .mcp(McpConfig::new().server_name("Sefir Secure API Example"))
}

fn refresh_config() -> RefreshConfig {
    RefreshConfig {
        ttl: Duration::from_secs(REFRESH_TTL_DAYS * 24 * 60 * 60),
    }
}

/// Builds the Secure API example application with process-local stores.
///
/// The configuration is for local development: it uses in-memory stores,
/// non-`Secure` cookies, a localhost host allowlist, a global rate limit, and
/// the interactive docs page. Do not deploy it as-is. For a multi-instance
/// demo with shared auth/throttle/challenge state, call [`app_with_redis`].
#[must_use]
pub fn app() -> App {
    let sessions =
        SessionManager::in_memory(SessionConfig::for_local_development()).expect("session config");
    let refresh = RefreshTokenManager::in_memory(refresh_config())
        .expect("refresh config")
        .with_sessions(sessions.clone());
    let api_keys = ApiKeyManager::in_memory();
    let throttle: Arc<dyn LoginThrottle> = Arc::new(LoginLimiter::default_limiter());
    let mfa_challenges = MfaChallengeService::in_memory(MfaChallengeConfig::default());
    let recent_auth: Arc<dyn RecentAuthStore> = Arc::new(
        RecentAuth::new(Duration::from_secs(REAUTH_TTL_SECS)).expect("recent auth config"),
    );
    build_demo_app(DemoStores {
        sessions,
        refresh,
        api_keys,
        throttle,
        mfa_challenges,
        recent_auth,
    })
}

/// Builds the Secure API example with Redis-backed shared sessions, refresh
/// tokens, API keys, login throttle, MFA challenges, and recent-auth windows.
///
/// TOTP factors and todo storage remain in-process demo data; use this to try
/// multi-instance auth behavior against a disposable Redis instance.
///
/// # Errors
///
/// Returns an error when Redis cannot be reached or a store/manager rejects
/// its configuration.
pub async fn app_with_redis(redis_url: &str) -> Result<App, Box<dyn std::error::Error>> {
    let sessions = SessionManager::new(
        Arc::new(RedisSessionStore::connect(redis_url).await?),
        SessionConfig::for_local_development(),
    )?;
    let refresh = RefreshTokenManager::new(
        Arc::new(RedisRefreshTokenStore::connect(redis_url).await?),
        refresh_config(),
    )?
    .with_sessions(sessions.clone());
    let api_keys = ApiKeyManager::new(Arc::new(RedisApiKeyStore::connect(redis_url).await?));
    let throttle: Arc<dyn LoginThrottle> =
        Arc::new(RedisLoginLimiter::connect(redis_url, LoginLimiterConfig::default()).await?);
    let mfa_challenges = MfaChallengeService::new(
        Arc::new(RedisMfaChallengeStore::connect(redis_url).await?),
        MfaChallengeConfig::default(),
    )?;
    let recent_auth: Arc<dyn RecentAuthStore> =
        Arc::new(RedisRecentAuth::connect(redis_url, Duration::from_secs(REAUTH_TTL_SECS)).await?);
    Ok(build_demo_app(DemoStores {
        sessions,
        refresh,
        api_keys,
        throttle,
        mfa_challenges,
        recent_auth,
    }))
}
