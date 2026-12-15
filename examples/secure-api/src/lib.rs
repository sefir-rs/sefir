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
//! MFA secrets are kept in plaintext memory here only to keep the demo
//! self-contained; a real deployment must encrypt them at rest and require
//! recent re-authentication before enrollment.
//!
//! Demo accounts (never use these passwords anywhere real):
//! `alice` / `alice-demo-password` (member), `bob` / `bob-demo-password`
//! (member), `viewer` / `viewer-demo-password` (viewer), `admin` /
//! `admin-demo-password` (admin).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::{HeaderMap, HeaderValue, StatusCode, header};
use sefir::prelude::*;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

const DEMO_HOST: &str = "127.0.0.1:3000";
const REFRESH_TTL_DAYS: u64 = 14;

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

#[derive(Clone)]
struct MfaFactor {
    secret_base32: String,
    last_used_step: Option<u64>,
    recovery_hashes: Vec<String>,
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct CreateTodo {
    #[validate(length(min = 1, max = 140))]
    title: String,
}

#[derive(Clone)]
struct DemoState {
    users: Arc<HashMap<String, UserRecord>>,
    hasher: PasswordHasher,
    sessions: SessionManager,
    refresh: RefreshTokenManager,
    throttle: LoginLimiter,
    mfa_challenges: MfaChallengeManager,
    mfa_factors: Arc<RwLock<HashMap<String, MfaFactor>>>,
    totp_config: TotpConfig,
    audit: Arc<MemoryAuditSink>,
    rbac: Rbac,
    todos: Arc<RwLock<BTreeMap<Uuid, StoredTodo>>>,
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
        state.throttle.check(&input.username),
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

    let user = state.users.get(&input.username);
    let valid = state.hasher.verify_or_dummy(
        &input.password,
        user.map(|record| record.password_hash.as_str()),
    );
    let Some(user) = user.filter(|_| valid) else {
        state.throttle.record_failure(&input.username);
        state.audit.record(
            AuditEvent::new(AuditAction::LoginFailed, AuditOutcome::Failure)
                .with_reason("invalid_credentials"),
        );
        return Err(ApiError::unauthorized("Invalid username or password."));
    };

    // Accounts with MFA receive a single-use challenge instead of a session.
    // No cookie is set and the throttle is only cleared after the second
    // factor succeeds.
    if state.mfa_factors.read().await.contains_key(&user.subject) {
        let challenge = state
            .mfa_challenges
            .issue(&user.subject, user.roles.clone())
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
    state.throttle.record_success(&input.username);

    let session = state
        .sessions
        .create(&user.subject, user.roles.clone(), Vec::new())
        .await
        .map_err(ApiError::internal_from)?;
    let refresh = state
        .refresh
        .issue(&user.subject, user.roles.clone(), Vec::new())
        .await
        .map_err(ApiError::internal_from)?;
    state.audit.record(
        AuditEvent::new(AuditAction::LoginSucceeded, AuditOutcome::Success)
            .with_subject(&user.subject)
            .with_method(AuthMethod::Session),
    );

    cookie_response(
        &state.sessions,
        &session.session_token,
        serde_json::json!({
            "subject": user.subject,
            "csrfToken": session.csrf_token,
            "refreshToken": refresh.token,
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
    let subject = user.subject().to_owned();
    let mut factors = state.mfa_factors.write().await;
    if factors.contains_key(&subject) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "mfa_already_enrolled",
            "MFA is already enabled for this account.",
        ));
    }
    let enrollment = enroll_totp(state.totp_config, "Sefir Secure API Example", &subject)
        .map_err(ApiError::internal_from)?;
    let secret = enrollment.secret_base32.clone();
    let otpauth_url = enrollment.otpauth_url.clone();
    let recovery_plain = enrollment.recovery_codes.codes().to_vec();
    factors.insert(
        subject.clone(),
        MfaFactor {
            secret_base32: secret.clone(),
            last_used_step: None,
            recovery_hashes: enrollment.recovery_codes.hashes().to_vec(),
        },
    );
    drop(factors);
    state.audit.record(
        AuditEvent::new(AuditAction::MfaEnrolled, AuditOutcome::Success)
            .with_subject(&subject)
            .with_method(user.method()),
    );
    Ok(Json(serde_json::json!({
        "secret": secret,
        "otpauthUrl": otpauth_url,
        "recoveryCodes": recovery_plain,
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
    let Some(challenge) = state.mfa_challenges.consume(&input.challenge) else {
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
    let username = state
        .users
        .iter()
        .find_map(|(name, record)| (record.subject == subject).then(|| name.clone()))
        .unwrap_or_else(|| subject.clone());
    if matches!(
        state.throttle.check(&username),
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

    let verified = {
        let mut factors = state.mfa_factors.write().await;
        let Some(factor) = factors.get_mut(&subject) else {
            drop(factors);
            state.throttle.record_failure(&username);
            state.audit.record(
                AuditEvent::new(AuditAction::MfaFailed, AuditOutcome::Failure)
                    .with_subject(&subject)
                    .with_reason("missing_factor"),
            );
            return Err(ApiError::unauthorized("Invalid authentication code."));
        };
        let code = input.code.trim();
        let looks_like_totp = code.len() == usize::from(state.totp_config.digits)
            && code.bytes().all(|byte| byte.is_ascii_digit());
        if looks_like_totp {
            match verify_totp(
                &factor.secret_base32,
                code,
                state.totp_config,
                SystemTime::now(),
                factor.last_used_step,
            ) {
                Ok(Some(step)) => {
                    factor.last_used_step = Some(step);
                    true
                }
                Ok(None) | Err(_) => false,
            }
        } else if let Some(index) = find_recovery_code(&factor.recovery_hashes, code) {
            factor.recovery_hashes.remove(index);
            true
        } else {
            false
        }
    };

    if !verified {
        state.throttle.record_failure(&username);
        state.audit.record(
            AuditEvent::new(AuditAction::MfaFailed, AuditOutcome::Failure)
                .with_subject(&subject)
                .with_reason("invalid_code"),
        );
        return Err(ApiError::unauthorized("Invalid authentication code."));
    }
    state.throttle.record_success(&username);
    state.audit.record(
        AuditEvent::new(AuditAction::MfaVerified, AuditOutcome::Success).with_subject(&subject),
    );

    let session = state
        .sessions
        .create(&subject, challenge.roles.clone(), Vec::new())
        .await
        .map_err(ApiError::internal_from)?;
    let refresh = state
        .refresh
        .issue(&subject, challenge.roles, Vec::new())
        .await
        .map_err(ApiError::internal_from)?;
    state.audit.record(
        AuditEvent::new(AuditAction::LoginSucceeded, AuditOutcome::Success)
            .with_subject(&subject)
            .with_method(AuthMethod::Session),
    );
    cookie_response(
        &state.sessions,
        &session.session_token,
        serde_json::json!({
            "subject": subject,
            "csrfToken": session.csrf_token,
            "refreshToken": refresh.token,
        }),
    )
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
        .rotate(&input.refresh_token)
        .await
        .map_err(ApiError::internal_from)?
    {
        RefreshRotation::Rotated(issued) => {
            let subject = issued.record.subject.clone();
            let roles = issued.record.roles.clone();
            let scopes = issued.record.scopes.clone();
            let session = state
                .sessions
                .create(&subject, roles, scopes)
                .await
                .map_err(ApiError::internal_from)?;
            state.audit.record(
                AuditEvent::new(AuditAction::RefreshRotated, AuditOutcome::Success)
                    .with_subject(&subject),
            );
            cookie_response(
                &state.sessions,
                &session.session_token,
                serde_json::json!({
                    "subject": subject,
                    "csrfToken": session.csrf_token,
                    "refreshToken": issued.token,
                }),
            )
        }
        RefreshRotation::ReuseDetected => {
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
        RefreshRotation::Invalid => {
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
    "/admin/audit",
    tag = "admin",
    summary = "Recent authentication audit events (admin only)"
)]
async fn admin_audit(
    user: AuthUser,
    State(state): State<DemoState>,
) -> ApiResult<Json<serde_json::Value>> {
    user.require_role("admin")?;
    let events = state.audit.events();
    let skip = events.len().saturating_sub(50);
    let value = serde_json::to_value(&events[skip..]).map_err(ApiError::internal_from)?;
    Ok(Json(value))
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

/// Builds the Secure API example application.
///
/// The configuration is for local development: it uses in-memory stores,
/// non-`Secure` cookies, a localhost host allowlist, a global rate limit, and
/// the interactive docs page. Do not deploy it as-is.
#[must_use]
pub fn app() -> App {
    let hasher = PasswordHasher::default();
    let users = build_users(&hasher);
    let sessions =
        SessionManager::in_memory(SessionConfig::for_local_development()).expect("session config");
    let refresh = RefreshTokenManager::in_memory(RefreshConfig {
        ttl: Duration::from_secs(REFRESH_TTL_DAYS * 24 * 60 * 60),
    })
    .expect("refresh config");
    let audit = Arc::new(MemoryAuditSink::new());
    let throttle = LoginLimiter::default_limiter();
    let mfa_challenges = MfaChallengeManager::default_manager();
    let rbac = Rbac::new()
        .grant("member", "todos:read")
        .grant("member", "todos:write")
        .grant("viewer", "todos:read")
        .grant("admin", "todos:read")
        .grant("admin", "todos:write");

    let auth = AuthService::new()
        .with_sessions(sessions.clone())
        .with_audit_sink(audit.clone());

    let state = DemoState {
        users: Arc::new(users),
        hasher,
        sessions,
        refresh,
        throttle,
        mfa_challenges,
        mfa_factors: Arc::new(RwLock::new(HashMap::new())),
        totp_config: TotpConfig::default(),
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
            refresh,
            logout,
            me,
            list_todos,
            create_todo,
            delete_todo,
            admin_audit,
        ])
        .openapi("Sefir Secure API Example", "0.3.0")
        .openapi_description(
            "Local demo of sessions, CSRF, MFA (TOTP + recovery codes), refresh rotation with reuse detection, RBAC, ownership checks, and audit events.",
        )
        .docs("/docs")
}
