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

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use totp_rs::{Algorithm, Builder, Secret as TotpSecret};

use crate::crypto::{constant_time_eq, random_hex, sha256_token};
use crate::error::AuthError;

const RECOVERY_CODE_BYTES: usize = 12;
const DEFAULT_RECOVERY_CODE_COUNT: usize = 10;
const MAX_RECOVERY_CODE_COUNT: usize = 32;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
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
}
