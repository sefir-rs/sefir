//! TOTP (RFC 6238) and one-time recovery codes.
//!
//! TOTP generation and verification use the `totp-rs` crate (HMAC-SHA1/256/512
//! via vetted primitives); this module adds Sefir configuration validation,
//! replay-step tracking, redacted enrollment output, and recovery codes.
//!
//! Applications own persistence: store the TOTP secret encrypted at rest, the
//! last accepted code step (for replay rejection), and the recovery-code
//! hashes. Use [`TotpEnrollment`] once at enrollment time to show the secret,
//! otpauth URL, and recovery codes to the user.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Builder, Secret as TotpSecret};

use crate::crypto::{constant_time_eq, random_hex, random_token, sha256_token};
use crate::error::AuthError;

const RECOVERY_CODE_BYTES: usize = 12;
const DEFAULT_RECOVERY_CODE_COUNT: usize = 10;
const MAX_RECOVERY_CODE_COUNT: usize = 32;
const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(300);
const MAX_PENDING_CHALLENGES: usize = 100_000;

/// Hash algorithm used for TOTP HMAC calculation.
///
/// SHA-1 is the interoperable default recommended by RFC 6238 and supported by
/// virtually all authenticator apps. SHA-256 and SHA-512 are available for
/// providers/apps that support them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TotpAlgorithm {
    /// HMAC-SHA-1 (default; widest authenticator support).
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl TotpAlgorithm {
    fn into_totp(self) -> Algorithm {
        match self {
            Self::Sha1 => Algorithm::SHA1,
            Self::Sha256 => Algorithm::SHA256,
            Self::Sha512 => Algorithm::SHA512,
        }
    }
}

/// TOTP settings.
///
/// Defaults: 6 digits, 30-second step, skew 1 (accept the previous and next
/// step for clock drift), SHA-1. `validate` rejects digits outside 6–8, a zero
/// step, or skew above 2 (larger windows make replay easier). `skew = 0`
/// disables drift tolerance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpConfig {
    /// Number of digits in each code (6–8).
    pub digits: u8,
    /// Time step in seconds (default 30).
    pub step_secs: u64,
    /// Number of adjacent steps accepted for clock drift (0–2).
    pub skew: u8,
    /// HMAC algorithm.
    pub algorithm: TotpAlgorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            step_secs: 30,
            skew: 1,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

impl TotpConfig {
    fn validate(&self) -> Result<(), AuthError> {
        if !(6..=8).contains(&self.digits) {
            return Err(AuthError::Config(
                "TOTP digits must be between 6 and 8".to_owned(),
            ));
        }
        if self.step_secs == 0 {
            return Err(AuthError::Config(
                "TOTP step_secs must be positive".to_owned(),
            ));
        }
        if self.skew > 2 {
            return Err(AuthError::Config("TOTP skew must be 0, 1, or 2".to_owned()));
        }
        Ok(())
    }
}

/// One-time recovery codes.
///
/// `plaintext` is returned once at enrollment; `hashes` (base64url SHA-256 of
/// the normalized uppercase code without dashes) is what an application stores.
/// Debug output redacts both lists.
pub struct RecoveryCodes {
    plaintext: Vec<String>,
    hashes: Vec<String>,
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodes")
            .field("count", &self.plaintext.len())
            .field("plaintext", &"[REDACTED]")
            .field("hashes", &"[REDACTED]")
            .finish()
    }
}

impl RecoveryCodes {
    /// Generates `count` random recovery codes (1–32) formatted as six groups
    /// of four uppercase hex characters separated by dashes. Each code carries
    /// 96 bits of entropy.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid count or [`AuthError::Rng`]
    /// if secure randomness fails.
    pub fn generate(count: usize) -> Result<Self, AuthError> {
        if count == 0 || count > MAX_RECOVERY_CODE_COUNT {
            return Err(AuthError::Config(format!(
                "recovery code count must be between 1 and {MAX_RECOVERY_CODE_COUNT}"
            )));
        }
        let mut plaintext = Vec::with_capacity(count);
        let mut hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let raw = random_hex(RECOVERY_CODE_BYTES)?.to_ascii_uppercase();
            let hashed = sha256_token(raw.as_bytes());
            let grouped = raw
                .as_bytes()
                .chunks(4)
                .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("-");
            plaintext.push(grouped);
            hashes.push(hashed);
        }
        Ok(Self { plaintext, hashes })
    }

    /// Returns the codes to show the user once.
    #[must_use]
    pub fn codes(&self) -> &[String] {
        &self.plaintext
    }

    /// Returns the hashes to store.
    #[must_use]
    pub fn hashes(&self) -> &[String] {
        &self.hashes
    }
}

/// Checks a presented recovery code against stored hashes.
///
/// Input is normalized by removing dashes/whitespace and uppercasing. The
/// comparison is constant-time and scans every stored hash. Returns the index
/// of the matching hash so the caller can atomically remove it (single use).
#[must_use]
pub fn find_recovery_code(stored_hashes: &[String], presented: &str) -> Option<usize> {
    let normalized = normalize_recovery_code(presented)?;
    if normalized.len() != RECOVERY_CODE_BYTES * 2
        || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    let computed = sha256_token(normalized.as_bytes());
    let mut matched = None;
    for (index, stored) in stored_hashes.iter().enumerate() {
        if constant_time_eq(computed.as_bytes(), stored.as_bytes()) {
            matched = Some(index);
        }
    }
    matched
}

fn normalize_recovery_code(input: &str) -> Option<String> {
    let normalized: String = input
        .chars()
        .filter(|ch| *ch != '-' && !ch.is_whitespace())
        .map(|ch| ch.to_ascii_uppercase())
        .collect();
    if normalized.is_empty() || normalized.len() > 64 {
        None
    } else {
        Some(normalized)
    }
}

/// TOTP enrollment material. Shown once; Debug output redacts every secret.
pub struct TotpEnrollment {
    /// Base32 TOTP secret to store encrypted at rest.
    pub secret_base32: String,
    /// `otpauth://` URL for a QR code or manual authenticator setup.
    pub otpauth_url: String,
    /// One-time recovery codes (plaintext + hashes).
    pub recovery_codes: RecoveryCodes,
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_url", &"[REDACTED]")
            .field("recovery_codes", &self.recovery_codes)
            .finish()
    }
}

/// Creates a new TOTP enrollment for `account_name` (for example an email or
/// username) under `issuer` (your service name), with 10 recovery codes.
///
/// The issuer and account name must be non-empty and must not contain `:`.
/// The otpauth URL and secret are sensitive; deliver them only to the
/// authenticated user enrolling MFA and never log them.
///
/// # Errors
///
/// Returns [`AuthError::Config`] for invalid configuration/issuer/account, or
/// [`AuthError::Rng`] if randomness fails.
pub fn enroll_totp(
    config: TotpConfig,
    issuer: &str,
    account_name: &str,
) -> Result<TotpEnrollment, AuthError> {
    config.validate()?;
    let issuer = issuer.trim();
    let account_name = account_name.trim();
    if issuer.is_empty() || issuer.contains(':') {
        return Err(AuthError::Config(
            "TOTP issuer must be non-empty and must not contain ':'".to_owned(),
        ));
    }
    if account_name.is_empty() || account_name.contains(':') {
        return Err(AuthError::Config(
            "TOTP account_name must be non-empty and must not contain ':'".to_owned(),
        ));
    }

    let totp = Builder::new()
        .with_algorithm(config.algorithm.into_totp())
        .with_digits(config.digits)
        .with_skew(u16::from(config.skew))
        .with_step_duration(config.step_secs)
        .with_issuer(Some(issuer))
        .with_account_name(account_name)
        .build()
        .map_err(|error| AuthError::Mfa(error.to_string()))?;
    let otpauth_url = totp
        .to_url()
        .map_err(|error| AuthError::Mfa(error.to_string()))?;
    let secret_base32 = totp.secret().to_base32();
    let recovery_codes = RecoveryCodes::generate(DEFAULT_RECOVERY_CODE_COUNT)?;

    Ok(TotpEnrollment {
        secret_base32,
        otpauth_url,
        recovery_codes,
    })
}

/// Verifies a TOTP code at `now`, enforcing one-time use via `last_used_step`.
///
/// Returns `Ok(Some(step))` when the code matches within the configured skew
/// window and `step` is newer than `last_used_step`; the caller must persist
/// `step` as the new `last_used_step` (atomically with any other state change).
/// Returns `Ok(None)` for wrong, malformed, or previously used codes.
///
/// The tolerance window means a code from the immediately previous step
/// (`step - 1`) can be accepted while the current step is active when
/// `skew = 1`; persisting the matched step prevents reusing that code within
/// the same or adjacent windows.
///
/// # Errors
///
/// Returns [`AuthError::Config`] for an invalid [`TotpConfig`] or stored
/// secret.
pub fn verify_totp(
    secret_base32: &str,
    code: &str,
    config: TotpConfig,
    now: SystemTime,
    last_used_step: Option<u64>,
) -> Result<Option<u64>, AuthError> {
    config.validate()?;
    let secret = TotpSecret::try_from_base32(secret_base32.trim())
        .map_err(|_| AuthError::Config("stored TOTP secret is not valid base32".to_owned()))?;
    let totp = Builder::new()
        .with_algorithm(config.algorithm.into_totp())
        .with_digits(config.digits)
        .with_skew(u16::from(config.skew))
        .with_step_duration(config.step_secs)
        .with_secret(secret)
        .build()
        .map_err(|error| AuthError::Mfa(error.to_string()))?;

    let code = code.trim();
    if code.len() != usize::from(config.digits) || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let Some(step) = totp.check(code, now_secs) else {
        return Ok(None);
    };
    if last_used_step.is_some_and(|last| step <= last) {
        return Ok(None);
    }
    Ok(Some(step))
}

/// Generates the current TOTP code for `secret_base32` at `now`.
///
/// This is useful for enrollment verification flows, internal tooling, and
/// tests. Treat the returned code like a password.
///
/// # Errors
///
/// Returns [`AuthError::Config`] for an invalid [`TotpConfig`] or stored
/// secret.
pub fn generate_totp(
    secret_base32: &str,
    config: TotpConfig,
    now: SystemTime,
) -> Result<String, AuthError> {
    config.validate()?;
    let secret = TotpSecret::try_from_base32(secret_base32.trim())
        .map_err(|_| AuthError::Config("stored TOTP secret is not valid base32".to_owned()))?;
    let totp = Builder::new()
        .with_algorithm(config.algorithm.into_totp())
        .with_digits(config.digits)
        .with_skew(u16::from(config.skew))
        .with_step_duration(config.step_secs)
        .with_secret(secret)
        .build()
        .map_err(|error| AuthError::Mfa(error.to_string()))?;
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    Ok(totp.generate(now_secs).to_string())
}

/// Configuration for [`MfaChallengeManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaChallengeConfig {
    /// How long a challenge token remains valid. Defaults to 5 minutes.
    pub ttl: Duration,
}

impl Default for MfaChallengeConfig {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_CHALLENGE_TTL,
        }
    }
}

/// A newly issued single-use MFA challenge token. Debug output redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedMfaChallenge {
    /// Raw challenge token returned to the client after password verification.
    pub token: String,
    /// Expiry as Unix seconds.
    pub expires_at: u64,
    /// Lifetime in whole seconds (for a client `expiresIn` hint).
    pub expires_in_secs: u64,
}

impl fmt::Debug for IssuedMfaChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedMfaChallenge")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Verified metadata of a consumed MFA challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaChallenge {
    /// Subject that completed password verification.
    pub subject: String,
    /// Roles captured when the password step succeeded.
    pub roles: Vec<String>,
    /// Expiry as Unix seconds.
    pub expires_at: u64,
}

#[derive(Debug, Default)]
struct ChallengeState {
    pending: HashMap<String, MfaChallenge>,
    last_prune: Option<Instant>,
}

/// Issues and atomically consumes single-use MFA challenge tokens.
///
/// After password verification succeeds for an MFA-enabled account, call
/// [`MfaChallengeManager::issue`] and return the token to the client **without
/// creating a session**. The client submits the token with a TOTP or recovery
/// code; [`MfaChallengeManager::consume`] removes it atomically, so only one
/// request can use a challenge and a failed verification attempt also consumes
/// it (the user must restart login, preventing parallel brute force).
///
/// Only SHA-256 hashes of challenge tokens are stored. Pending challenges are
/// bounded at 100,000; issuing beyond capacity fails closed until expired
/// entries are pruned. State is process-local; multi-instance deployments need
/// a shared store with the same atomic consume semantics.
#[derive(Clone)]
pub struct MfaChallengeManager {
    config: Arc<MfaChallengeConfig>,
    state: Arc<Mutex<ChallengeState>>,
}

impl fmt::Debug for MfaChallengeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .len();
        f.debug_struct("MfaChallengeManager")
            .field("config", &self.config)
            .field("pending", &pending)
            .finish()
    }
}

impl MfaChallengeManager {
    /// Creates a manager with the given configuration.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `ttl` is zero.
    pub fn new(config: MfaChallengeConfig) -> Result<Self, AuthError> {
        if config.ttl.is_zero() {
            return Err(AuthError::Config(
                "MFA challenge ttl must be positive".to_owned(),
            ));
        }
        Ok(Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(ChallengeState::default())),
        })
    }

    /// Creates a manager with the default 5-minute TTL.
    #[must_use]
    #[allow(
        clippy::expect_used,
        reason = "infallible: built-in defaults satisfy the constructor invariants"
    )]
    pub fn default_manager() -> Self {
        Self::new(MfaChallengeConfig::default()).expect("default MFA challenge TTL is valid")
    }

    /// Issues a challenge for `subject` using the current system time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] or [`AuthError::Mfa`] when randomness fails
    /// or too many challenges are pending.
    pub fn issue(
        &self,
        subject: impl Into<String>,
        roles: Vec<String>,
    ) -> Result<IssuedMfaChallenge, AuthError> {
        self.issue_at(SystemTime::now(), subject, roles)
    }

    /// Issues a challenge at an explicit time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] or [`AuthError::Mfa`] when randomness fails
    /// or too many challenges are pending.
    pub fn issue_at(
        &self,
        now: SystemTime,
        subject: impl Into<String>,
        roles: Vec<String>,
    ) -> Result<IssuedMfaChallenge, AuthError> {
        let now_secs = unix_secs(now);
        let token = random_token(32)?;
        let token_hash = sha256_token(token.as_bytes());
        let expires_at = now_secs.saturating_add(self.config.ttl.as_secs());

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prune_due = state
            .last_prune
            .is_none_or(|last| last.elapsed() >= self.config.ttl);
        if state.pending.len() >= MAX_PENDING_CHALLENGES || prune_due {
            state
                .pending
                .retain(|_, challenge| challenge.expires_at > now_secs);
            state.last_prune = Some(Instant::now());
        }
        if state.pending.len() >= MAX_PENDING_CHALLENGES {
            return Err(AuthError::Mfa(
                "too many pending MFA challenges; retry later".to_owned(),
            ));
        }
        state.pending.insert(
            token_hash,
            MfaChallenge {
                subject: subject.into(),
                roles,
                expires_at,
            },
        );
        Ok(IssuedMfaChallenge {
            token,
            expires_at,
            expires_in_secs: self.config.ttl.as_secs(),
        })
    }

    /// Atomically removes and returns a challenge if it exists and has not
    /// expired at the current time. The challenge is consumed even when the
    /// subsequent factor verification fails.
    #[must_use]
    pub fn consume(&self, token: &str) -> Option<MfaChallenge> {
        self.consume_at(token, SystemTime::now())
    }

    /// Atomically consumes a challenge at an explicit time.
    #[must_use]
    pub fn consume_at(&self, token: &str, now: SystemTime) -> Option<MfaChallenge> {
        if token.is_empty() || token.len() > 512 {
            return None;
        }
        let token_hash = sha256_token(token.as_bytes());
        let challenge = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .remove(&token_hash)?;
        if unix_secs(now) >= challenge.expires_at {
            return None;
        }
        Some(challenge)
    }

    /// Returns how many challenges are pending (for metrics/tests).
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .len()
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Async storage backend for single-use MFA challenge tokens.
///
/// Implementations store only the SHA-256 `token_hash` and challenge metadata,
/// enforce expiry, and make [`Self::insert`] capacity-bounded and
/// [`Self::consume`] atomic (delete-and-return), so a token can be consumed at
/// most once even across concurrent instances. Timestamps are Unix seconds.
#[async_trait]
pub trait MfaChallengeStore: Send + Sync {
    /// Stores a new challenge unless capacity is exhausted or the token hash
    /// already exists. Expired entries should be pruned before the capacity
    /// check so the cap applies to live challenges.
    async fn insert(
        &self,
        token_hash: &str,
        challenge: MfaChallenge,
        now_secs: u64,
    ) -> Result<(), AuthError>;

    /// Atomically removes and returns the challenge for `token_hash` when it
    /// exists and has not expired at `now_secs`.
    async fn consume(
        &self,
        token_hash: &str,
        now_secs: u64,
    ) -> Result<Option<MfaChallenge>, AuthError>;

    /// Returns the number of unexpired pending challenges.
    async fn pending_count(&self, now_secs: u64) -> Result<usize, AuthError>;

    /// Deletes challenges expired at or before `now_secs`, returning how many
    /// rows/keys were removed.
    async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError>;
}

/// Process-local [`MfaChallengeStore`] with a bounded pending table.
#[derive(Debug)]
pub struct MemoryMfaChallengeStore {
    pending: Mutex<HashMap<String, MfaChallenge>>,
    max_pending: usize,
}

impl Default for MemoryMfaChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryMfaChallengeStore {
    /// Creates a store bounded to 100,000 live pending challenges.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_pending(MAX_PENDING_CHALLENGES)
    }

    /// Creates a store with an explicit pending-challenge capacity.
    #[must_use]
    pub fn with_max_pending(max_pending: usize) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            max_pending,
        }
    }
}

#[async_trait]
impl MfaChallengeStore for MemoryMfaChallengeStore {
    async fn insert(
        &self,
        token_hash: &str,
        challenge: MfaChallenge,
        now_secs: u64,
    ) -> Result<(), AuthError> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.retain(|_, entry| entry.expires_at > now_secs);
        if pending.len() >= self.max_pending {
            return Err(AuthError::Mfa(
                "too many pending MFA challenges; retry later".to_owned(),
            ));
        }
        if pending.contains_key(token_hash) {
            return Err(AuthError::Store(
                "MFA challenge token hash already exists".to_owned(),
            ));
        }
        pending.insert(token_hash.to_owned(), challenge);
        Ok(())
    }

    async fn consume(
        &self,
        token_hash: &str,
        now_secs: u64,
    ) -> Result<Option<MfaChallenge>, AuthError> {
        let challenge = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(token_hash);
        Ok(challenge.filter(|entry| entry.expires_at > now_secs))
    }

    async fn pending_count(&self, now_secs: u64) -> Result<usize, AuthError> {
        Ok(self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|entry| entry.expires_at > now_secs)
            .count())
    }

    async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = pending.len();
        pending.retain(|_, entry| entry.expires_at > now_secs);
        Ok(before.saturating_sub(pending.len()))
    }
}

/// Async single-use MFA challenge manager backed by any [`MfaChallengeStore`].
///
/// This is the shared/multi-instance counterpart of the synchronous
/// [`MfaChallengeManager`]: it hashes raw tokens with SHA-256 before storage,
/// applies the configured TTL, and returns redacted challenge output.
#[derive(Clone)]
pub struct MfaChallengeService {
    config: Arc<MfaChallengeConfig>,
    store: Arc<dyn MfaChallengeStore>,
}

impl fmt::Debug for MfaChallengeService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaChallengeService")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl MfaChallengeService {
    /// Creates a service over `store` with `config`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `ttl` is zero.
    pub fn new(
        store: Arc<dyn MfaChallengeStore>,
        config: MfaChallengeConfig,
    ) -> Result<Self, AuthError> {
        if config.ttl.is_zero() {
            return Err(AuthError::Config(
                "MFA challenge ttl must be positive".to_owned(),
            ));
        }
        Ok(Self {
            config: Arc::new(config),
            store,
        })
    }

    /// Creates a service over a process-local memory store with the default
    /// 5-minute TTL.
    #[must_use]
    pub fn in_memory(config: MfaChallengeConfig) -> Self {
        // Config validation is delegated to `new`; the default TTL is always valid.
        Self::new(Arc::new(MemoryMfaChallengeStore::new()), config)
            .unwrap_or_else(|error| panic!("invalid MFA challenge config: {error}"))
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &MfaChallengeConfig {
        &self.config
    }

    /// Issues a challenge for `subject` using the current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`], [`AuthError::Mfa`] when capacity is full,
    /// or [`AuthError::Store`] on backend failure.
    pub async fn issue(
        &self,
        subject: impl Into<String>,
        roles: Vec<String>,
    ) -> Result<IssuedMfaChallenge, AuthError> {
        self.issue_at(SystemTime::now(), subject, roles).await
    }

    /// Issues a challenge at an explicit time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`], [`AuthError::Mfa`] when capacity is full,
    /// or [`AuthError::Store`] on backend failure.
    pub async fn issue_at(
        &self,
        now: SystemTime,
        subject: impl Into<String>,
        roles: Vec<String>,
    ) -> Result<IssuedMfaChallenge, AuthError> {
        let now_secs = unix_secs(now);
        let token = random_token(32)?;
        let token_hash = sha256_token(token.as_bytes());
        let expires_at = now_secs.saturating_add(self.config.ttl.as_secs());
        let challenge = MfaChallenge {
            subject: subject.into(),
            roles,
            expires_at,
        };
        self.store.insert(&token_hash, challenge, now_secs).await?;
        Ok(IssuedMfaChallenge {
            token,
            expires_at,
            expires_in_secs: self.config.ttl.as_secs(),
        })
    }

    /// Atomically consumes and returns a live challenge for `token` now.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] when the backend fails.
    pub async fn consume(&self, token: &str) -> Result<Option<MfaChallenge>, AuthError> {
        self.consume_at(token, SystemTime::now()).await
    }

    /// Atomically consumes a challenge at an explicit time. Invalid,
    /// unknown, and expired tokens return `Ok(None)` after removal.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] when the backend fails.
    pub async fn consume_at(
        &self,
        token: &str,
        now: SystemTime,
    ) -> Result<Option<MfaChallenge>, AuthError> {
        if token.is_empty() || token.len() > 512 {
            return Ok(None);
        }
        let token_hash = sha256_token(token.as_bytes());
        let now_secs = unix_secs(now);
        let challenge = self.store.consume(&token_hash, now_secs).await?;
        Ok(challenge.filter(|entry| entry.expires_at > now_secs))
    }

    /// Returns the number of currently live pending challenges.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] when the backend fails.
    pub async fn pending_count(&self) -> Result<usize, AuthError> {
        self.store.pending_count(unix_secs(SystemTime::now())).await
    }

    /// Removes expired challenges now.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] when the backend fails.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.store
            .purge_expired_at(unix_secs(SystemTime::now()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use totp_rs::{Builder, Secret};

    fn rfc_secret(ascii: &[u8]) -> String {
        Secret::from(ascii.to_vec()).to_base32()
    }

    #[test]
    fn rfc_6238_sha1_test_vector_verifies() {
        // RFC 6238 Appendix B: secret "12345678901234567890", T = 59 s.
        let secret = rfc_secret(b"12345678901234567890");
        let config = TotpConfig {
            digits: 8,
            step_secs: 30,
            skew: 0,
            algorithm: TotpAlgorithm::Sha1,
        };
        let now = UNIX_EPOCH + Duration::from_secs(59);
        let step = verify_totp(&secret, "94287082", config, now, None)
            .expect("valid secret")
            .expect("RFC 6238 vector matches");
        assert_eq!(step, 1);
    }

    #[test]
    fn rfc_6238_sha256_and_sha512_vectors_verify() {
        let now = UNIX_EPOCH + Duration::from_secs(59);
        let sha256 = rfc_secret(b"12345678901234567890123456789012");
        let config256 = TotpConfig {
            digits: 8,
            step_secs: 30,
            skew: 0,
            algorithm: TotpAlgorithm::Sha256,
        };
        assert!(
            verify_totp(&sha256, "46119246", config256, now, None)
                .expect("valid")
                .is_some()
        );

        let sha512 =
            rfc_secret(b"1234567890123456789012345678901234567890123456789012345678901234");
        let config512 = TotpConfig {
            digits: 8,
            step_secs: 30,
            skew: 0,
            algorithm: TotpAlgorithm::Sha512,
        };
        assert!(
            verify_totp(&sha512, "90693936", config512, now, None)
                .expect("valid")
                .is_some()
        );
    }

    #[test]
    fn enrollment_generates_valid_secret_url_and_redacted_recovery_codes() {
        let enrollment = enroll_totp(TotpConfig::default(), "Sefir Example", "alice@example.com")
            .expect("enrollment");
        assert!(!enrollment.secret_base32.is_empty());
        assert!(enrollment.otpauth_url.starts_with("otpauth://totp/"));
        assert!(enrollment.otpauth_url.contains("secret="));
        assert!(enrollment.otpauth_url.contains("issuer=Sefir"));
        assert_eq!(enrollment.recovery_codes.codes().len(), 10);
        assert_eq!(enrollment.recovery_codes.hashes().len(), 10);
        assert!(
            enrollment
                .recovery_codes
                .codes()
                .iter()
                .all(|code| code.len() == 29 && code.matches('-').count() == 5)
        );

        let debug = format!("{enrollment:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(&enrollment.secret_base32));
        assert!(!debug.contains(&enrollment.recovery_codes.codes()[0]));
        assert!(!debug.contains(&enrollment.recovery_codes.hashes()[0]));
        assert!(!debug.contains("otpauth://"));
    }

    #[test]
    fn totp_replay_wrong_code_and_skew_are_enforced() {
        let totp = Builder::new()
            .with_issuer(Some("Sefir"))
            .with_account_name("alice@example.com")
            .build()
            .expect("totp");
        let secret = totp.secret().to_base32();
        let config = TotpConfig {
            skew: 1,
            ..TotpConfig::default()
        };
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let now_secs = 1_700_000_000_u64;
        let code = totp.generate(now_secs).to_string();
        let step = now_secs / 30;

        assert_eq!(
            verify_totp(&secret, &code, config, now, None).expect("valid"),
            Some(step)
        );
        // Reusing the same code (same step) is rejected when last_used_step is
        // persisted.
        assert_eq!(
            verify_totp(&secret, &code, config, now, Some(step)).expect("valid"),
            None
        );
        // Wrong or malformed codes are rejected.
        assert_eq!(
            verify_totp(&secret, "000000", config, now, None).expect("valid"),
            None
        );
        assert_eq!(
            verify_totp(&secret, "abcdef", config, now, None).expect("valid"),
            None
        );

        // Previous-step code is accepted with skew=1 but not with skew=0, and
        // never after a newer step was recorded.
        let previous_code = totp.generate(now_secs - 30).to_string();
        assert_eq!(
            verify_totp(
                &secret,
                &previous_code,
                TotpConfig { skew: 0, ..config },
                now,
                None
            )
            .expect("valid"),
            None
        );
        assert_eq!(
            verify_totp(&secret, &previous_code, config, now, None).expect("valid"),
            Some(step - 1)
        );
        assert_eq!(
            verify_totp(&secret, &previous_code, config, now, Some(step)).expect("valid"),
            None
        );
    }

    #[test]
    fn recovery_codes_verify_once_and_ignore_formatting() {
        let codes = RecoveryCodes::generate(4).expect("codes");
        let stored = codes.hashes();
        let first = &codes.codes()[0];

        // Lowercase and missing dashes / extra whitespace normalize to the code.
        let messy = format!(" {} ", first.to_ascii_lowercase().replace('-', " "));
        assert_eq!(find_recovery_code(stored, &messy), Some(0));
        assert_eq!(find_recovery_code(stored, &codes.codes()[3]), Some(3));
        assert_eq!(
            find_recovery_code(stored, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF"),
            None
        );
        assert_eq!(find_recovery_code(stored, ""), None);
        assert_eq!(find_recovery_code(stored, "not-a-code"), None);

        // After the application removes the used hash, it no longer verifies.
        let mut remaining = stored.to_vec();
        remaining.remove(0);
        assert_eq!(find_recovery_code(&remaining, first), None);
        assert_eq!(find_recovery_code(&remaining, &codes.codes()[1]), Some(0));
    }

    #[test]
    fn invalid_configs_and_secrets_are_rejected() {
        assert!(matches!(
            enroll_totp(TotpConfig::default(), "", "alice"),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            enroll_totp(TotpConfig::default(), "Sefir:Prod", "alice"),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            enroll_totp(TotpConfig::default(), "Sefir", ""),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            enroll_totp(
                TotpConfig {
                    digits: 5,
                    ..TotpConfig::default()
                },
                "Sefir",
                "alice"
            ),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            RecoveryCodes::generate(0),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            RecoveryCodes::generate(33),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            verify_totp(
                "not base32 !!!",
                "123456",
                TotpConfig::default(),
                SystemTime::now(),
                None
            ),
            Err(AuthError::Config(_))
        ));
    }

    #[test]
    fn generated_totp_roundtrips_and_respects_last_used_step() {
        let enrollment = enroll_totp(TotpConfig::default(), "Sefir Example", "alice@example.com")
            .expect("enrollment");
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let code = generate_totp(&enrollment.secret_base32, TotpConfig::default(), now)
            .expect("code generated");
        assert_eq!(code.len(), 6);
        let step = verify_totp(
            &enrollment.secret_base32,
            &code,
            TotpConfig::default(),
            now,
            None,
        )
        .expect("verify")
        .expect("valid");
        assert_eq!(
            verify_totp(
                &enrollment.secret_base32,
                &code,
                TotpConfig::default(),
                now,
                Some(step)
            )
            .expect("verify"),
            None
        );
    }

    #[test]
    fn mfa_challenges_are_single_use_expiring_and_redacted() {
        let manager = MfaChallengeManager::default_manager();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        let issued = manager
            .issue_at(now, "user-1", vec!["member".to_owned()])
            .expect("challenge issued");
        assert_eq!(issued.token.len(), 43);
        assert_eq!(issued.expires_in_secs, 300);
        assert_eq!(issued.expires_at, 1_700_000_300);
        assert!(!format!("{issued:?}").contains(&issued.token));
        assert_eq!(manager.pending_count(), 1);

        let consumed = manager
            .consume_at(&issued.token, now + Duration::from_secs(60))
            .expect("challenge consumed");
        assert_eq!(consumed.subject, "user-1");
        assert_eq!(consumed.roles, vec!["member".to_owned()]);
        // Single-use: a second consume fails, and a failed factor attempt also
        // cannot reuse the challenge.
        assert!(manager.consume_at(&issued.token, now).is_none());
        assert_eq!(manager.pending_count(), 0);

        // Expired challenges are removed and rejected.
        let expired = manager
            .issue_at(now, "user-2", vec![])
            .expect("challenge issued");
        assert!(
            manager
                .consume_at(&expired.token, now + Duration::from_secs(300))
                .is_none()
        );
        assert_eq!(manager.pending_count(), 0);

        assert!(manager.consume_at("", now).is_none());
        assert!(manager.consume_at("not-a-token", now).is_none());
        assert!(
            MfaChallengeManager::new(MfaChallengeConfig {
                ttl: Duration::ZERO
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn async_challenge_service_is_single_use_expiring_and_capacity_bounded() {
        let store = Arc::new(MemoryMfaChallengeStore::with_max_pending(1));
        let service = MfaChallengeService::new(
            store,
            MfaChallengeConfig {
                ttl: Duration::from_secs(30),
            },
        )
        .expect("service");
        let start_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let start = UNIX_EPOCH + Duration::from_secs(start_secs);
        let issued = service
            .issue_at(start, "user-1", vec!["member".to_owned()])
            .await
            .expect("issue");
        assert_eq!(issued.expires_at, start_secs + 30);
        assert_eq!(issued.expires_in_secs, 30);
        assert!(!format!("{issued:?}").contains(&issued.token));
        assert!(matches!(
            service
                .issue_at(start, "user-2", vec!["member".to_owned()])
                .await,
            Err(AuthError::Mfa(_))
        ));
        assert_eq!(service.pending_count().await.expect("count"), 1);

        assert!(
            service
                .consume_at("not-a-token", start)
                .await
                .expect("wrong")
                .is_none()
        );
        let consumed = service
            .consume_at(&issued.token, start + Duration::from_secs(1))
            .await
            .expect("consume")
            .expect("challenge");
        assert_eq!(consumed.subject, "user-1");
        assert_eq!(consumed.roles, vec!["member".to_owned()]);
        assert!(
            service
                .consume_at(&issued.token, start + Duration::from_secs(1))
                .await
                .expect("replay")
                .is_none()
        );
        assert_eq!(service.pending_count().await.expect("count"), 0);

        let expiring = service
            .issue_at(start, "user-2", Vec::new())
            .await
            .expect("issue expiring");
        assert!(
            service
                .consume_at(&expiring.token, start + Duration::from_secs(30))
                .await
                .expect("expired")
                .is_none()
        );
        let expired = service
            .issue_at(start, "user-3", Vec::new())
            .await
            .expect("issue expired");
        let _ = expired;
        // `pending_count` uses wall-clock time, so exercise store-level purge
        // deterministically instead.
        let store = MemoryMfaChallengeStore::with_max_pending(4);
        store
            .insert(
                "a",
                MfaChallenge {
                    subject: "a".to_owned(),
                    roles: Vec::new(),
                    expires_at: 100,
                },
                10,
            )
            .await
            .expect("insert");
        assert_eq!(store.purge_expired_at(100).await.expect("purge"), 1);
        assert_eq!(store.pending_count(10).await.expect("count"), 0);
    }
}
