//! Persistent enrolled-MFA-factor helpers built on [`MfaFactorStore`].
//!
//! [`MfaFactorService`] owns enrollment, sealed-secret storage, single-use
//! recovery-code consumption, and TOTP replay prevention so applications do not
//! hand-roll those transitions. Store implementations provide atomic
//! optimistic step updates and atomic recovery-hash removal.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::crypto::constant_time_eq;
use crate::error::AuthError;
use crate::mfa::{
    RecoveryCodes, TotpConfig, TotpEnrollment, enroll_totp, find_recovery_code, verify_totp,
};
use crate::totp_cipher::TotpSecretProtector;

/// Stored MFA enrollment record (sealed secret + recovery-code hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaFactorRecord {
    /// Account subject.
    pub subject: String,
    /// Sealed TOTP secret produced by the configured protector.
    pub sealed_secret: String,
    /// Highest accepted TOTP time step (replay prevention).
    pub last_used_step: Option<u64>,
    /// One-time recovery-code hashes (SHA-256, base64url).
    pub recovery_hashes: Vec<String>,
    /// Enrollment time as Unix seconds.
    pub enrolled_at: u64,
}

/// Async storage for enrolled MFA factors.
#[async_trait]
pub trait MfaFactorStore: Send + Sync {
    /// Inserts a new factor, rejecting an existing subject.
    async fn create(&self, record: MfaFactorRecord) -> Result<(), AuthError>;
    /// Returns the factor for `subject`, if enrolled.
    async fn get(&self, subject: &str) -> Result<Option<MfaFactorRecord>, AuthError>;
    /// Atomically advances `last_used_step` when the stored value equals
    /// `expected` and `new_step` is newer. Returns whether it updated.
    async fn advance_step(
        &self,
        subject: &str,
        expected: Option<u64>,
        new_step: u64,
    ) -> Result<bool, AuthError>;
    /// Atomically removes one matching recovery-code hash. Returns whether it
    /// was present.
    async fn consume_recovery_hash(&self, subject: &str, hash: &str) -> Result<bool, AuthError>;
    /// Deletes the factor for `subject`, returning whether it existed.
    async fn delete(&self, subject: &str) -> Result<bool, AuthError>;
    /// Returns a snapshot of all factor records (for admin views).
    async fn list(&self) -> Result<Vec<MfaFactorRecord>, AuthError>;
}

/// Result of a successful factor verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaFactorVerification {
    /// A fresh TOTP step was accepted and persisted.
    Totp {
        /// Accepted TOTP time step.
        step: u64,
    },
    /// A recovery code was consumed; `remaining` hashes remain.
    RecoveryCode {
        /// Remaining unused recovery codes.
        remaining: usize,
    },
}

/// In-memory [`MfaFactorStore`] for tests and single-process demos.
#[derive(Debug, Default)]
pub struct MemoryMfaFactorStore {
    records: std::sync::Mutex<std::collections::HashMap<String, MfaFactorRecord>>,
}

impl MemoryMfaFactorStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl MfaFactorStore for MemoryMfaFactorStore {
    async fn create(&self, record: MfaFactorRecord) -> Result<(), AuthError> {
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if records.contains_key(&record.subject) {
            return Err(AuthError::Store("MFA factor already exists".to_owned()));
        }
        records.insert(record.subject.clone(), record);
        Ok(())
    }

    async fn get(&self, subject: &str) -> Result<Option<MfaFactorRecord>, AuthError> {
        Ok(self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(subject)
            .cloned())
    }

    async fn advance_step(
        &self,
        subject: &str,
        expected: Option<u64>,
        new_step: u64,
    ) -> Result<bool, AuthError> {
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(record) = records.get_mut(subject) else {
            return Ok(false);
        };
        if record.last_used_step != expected
            || record.last_used_step.is_some_and(|last| new_step <= last)
        {
            return Ok(false);
        }
        record.last_used_step = Some(new_step);
        Ok(true)
    }

    async fn consume_recovery_hash(&self, subject: &str, hash: &str) -> Result<bool, AuthError> {
        let mut records = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(record) = records.get_mut(subject) else {
            return Ok(false);
        };
        let position = record
            .recovery_hashes
            .iter()
            .position(|stored| constant_time_eq(stored.as_bytes(), hash.as_bytes()));
        if let Some(position) = position {
            record.recovery_hashes.remove(position);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn delete(&self, subject: &str) -> Result<bool, AuthError> {
        Ok(self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(subject)
            .is_some())
    }

    async fn list(&self) -> Result<Vec<MfaFactorRecord>, AuthError> {
        let mut records: Vec<_> = self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        records.sort_by(|left, right| left.subject.cmp(&right.subject));
        Ok(records)
    }
}

/// Enrollment, sealed-secret, replay-prevention, and recovery-code helper.
#[derive(Clone)]
pub struct MfaFactorService {
    store: Arc<dyn MfaFactorStore>,
    protector: Arc<dyn TotpSecretProtector>,
    config: TotpConfig,
    issuer: String,
    recovery_codes: usize,
}

impl std::fmt::Debug for MfaFactorService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaFactorService")
            .field("config", &self.config)
            .field("issuer", &self.issuer)
            .field("recovery_codes", &self.recovery_codes)
            .finish_non_exhaustive()
    }
}

impl MfaFactorService {
    /// Creates a service with 10 recovery codes.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid TOTP configuration or
    /// issuer.
    pub fn new(
        store: Arc<dyn MfaFactorStore>,
        protector: Arc<dyn TotpSecretProtector>,
        config: TotpConfig,
        issuer: impl Into<String>,
    ) -> Result<Self, AuthError> {
        let issuer = issuer.into();
        let issuer = issuer.trim();
        if issuer.is_empty() || issuer.contains(':') {
            return Err(AuthError::Config(
                "TOTP issuer must be non-empty and must not contain ':'".to_owned(),
            ));
        }
        // Validate TOTP config through the public enrollment generator.
        enroll_totp(config, issuer, "validation")?;
        Ok(Self {
            store,
            protector,
            config,
            issuer: issuer.to_owned(),
            recovery_codes: 10,
        })
    }

    /// Sets the number of generated recovery codes (1..=32).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `count` is outside 1..=32.
    pub fn with_recovery_codes(mut self, count: usize) -> Result<Self, AuthError> {
        if count == 0 || count > 32 {
            return Err(AuthError::Config(
                "recovery code count must be between 1 and 32".to_owned(),
            ));
        }
        self.recovery_codes = count;
        Ok(self)
    }

    /// Returns the active TOTP configuration.
    #[must_use]
    pub fn config(&self) -> TotpConfig {
        self.config
    }

    /// Enrolls `subject` at `now`, storing only a sealed secret and recovery
    /// hashes. The returned enrollment contains the one-time plaintext secret,
    /// `otpauth://` URL, and recovery codes; deliver them once to the account
    /// owner and never log them.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid subject/account input,
    /// [`AuthError::Store`] when already enrolled or storage fails, and
    /// encryption/randomness errors.
    pub async fn enroll(
        &self,
        subject: &str,
        account_name: &str,
        now: SystemTime,
    ) -> Result<TotpEnrollment, AuthError> {
        let subject = subject.trim();
        if subject.is_empty() || subject.len() > 256 {
            return Err(AuthError::Config(
                "MFA subject must be 1..=256 bytes".to_owned(),
            ));
        }
        let enrollment = enroll_totp(self.config, &self.issuer, account_name)?;
        let sealed_secret = self.protector.seal(subject, &enrollment.secret_base32)?;
        let generated = RecoveryCodes::generate(self.recovery_codes)?;
        // RecoveryCodes::generate inside enroll_totp used the default count 10
        // when self.recovery_codes differs; replace with our requested count.
        let recovery = if self.recovery_codes == 10 {
            enrollment.recovery_codes
        } else {
            generated
        };
        let record = MfaFactorRecord {
            subject: subject.to_owned(),
            sealed_secret,
            last_used_step: None,
            recovery_hashes: recovery.hashes().to_vec(),
            enrolled_at: now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        };
        self.store.create(record).await?;
        Ok(TotpEnrollment {
            secret_base32: enrollment.secret_base32,
            otpauth_url: enrollment.otpauth_url,
            recovery_codes: recovery,
        })
    }

    /// Returns whether `subject` has an enrolled factor.
    ///
    /// # Errors
    ///
    /// Returns store errors.
    pub async fn is_enrolled(&self, subject: &str) -> Result<bool, AuthError> {
        Ok(self.store.get(subject).await?.is_some())
    }

    /// Returns a snapshot of enrolled factor records.
    ///
    /// # Errors
    ///
    /// Returns store errors.
    pub async fn list(&self) -> Result<Vec<MfaFactorRecord>, AuthError> {
        self.store.list().await
    }

    /// Deletes an enrollment for `subject`.
    ///
    /// # Errors
    ///
    /// Returns store errors.
    pub async fn delete(&self, subject: &str) -> Result<bool, AuthError> {
        self.store.delete(subject).await
    }

    /// Verifies a TOTP code or recovery code at `now`, atomically consuming a
    /// fresh TOTP step or recovery hash. Unknown subjects, wrong codes,
    /// replayed steps, and races return `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid TOTP config/secret or
    /// [`AuthError::Store`] when persistence fails.
    pub async fn verify(
        &self,
        subject: &str,
        code: &str,
        now: SystemTime,
    ) -> Result<Option<MfaFactorVerification>, AuthError> {
        let Some(record) = self.store.get(subject).await? else {
            return Ok(None);
        };
        let code = code.trim();
        let looks_like_totp = code.len() == usize::from(self.config.digits)
            && code.bytes().all(|byte| byte.is_ascii_digit());
        if looks_like_totp {
            let Ok(secret) = self.protector.open(subject, &record.sealed_secret) else {
                return Ok(None);
            };
            let Some(step) = verify_totp(
                secret.expose_secret(),
                code,
                self.config,
                now,
                record.last_used_step,
            )?
            else {
                return Ok(None);
            };
            if self
                .store
                .advance_step(subject, record.last_used_step, step)
                .await?
            {
                Ok(Some(MfaFactorVerification::Totp { step }))
            } else {
                Ok(None)
            }
        } else {
            let Some(index) = find_recovery_code(&record.recovery_hashes, code) else {
                return Ok(None);
            };
            let hash = record.recovery_hashes[index].clone();
            if self.store.consume_recovery_hash(subject, &hash).await? {
                Ok(Some(MfaFactorVerification::RecoveryCode {
                    remaining: record.recovery_hashes.len().saturating_sub(1),
                }))
            } else {
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mfa::generate_totp;
    use crate::totp_cipher::TotpSecretCipher;
    use std::time::Duration;

    #[tokio::test]
    async fn enroll_verify_totp_replay_and_recovery_codes_are_atomic() {
        let store = Arc::new(MemoryMfaFactorStore::new());
        let cipher = Arc::new(TotpSecretCipher::generate().expect("cipher"));
        let service =
            MfaFactorService::new(store.clone(), cipher, TotpConfig::default(), "Sefir Tests")
                .expect("service")
                .with_recovery_codes(2)
                .expect("count");
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let enrollment = service
            .enroll("user-1", "alice@example.com", now)
            .await
            .expect("enroll");
        assert_eq!(enrollment.recovery_codes.codes().len(), 2);
        // Enrollment stores only sealed secret and recovery hashes.
        let stored = store.get("user-1").await.expect("get").expect("record");
        assert!(!stored.sealed_secret.contains(&enrollment.secret_base32));
        assert_eq!(stored.recovery_hashes.len(), 2);
        assert_eq!(stored.last_used_step, None);
        // Duplicate enrollment is rejected.
        assert!(matches!(
            service.enroll("user-1", "alice@example.com", now).await,
            Err(AuthError::Store(_))
        ));
        assert!(service.is_enrolled("user-1").await.expect("enrolled"));
        assert_eq!(service.list().await.expect("list").len(), 1);

        let code =
            generate_totp(&enrollment.secret_base32, TotpConfig::default(), now).expect("code");
        let verified = service
            .verify("user-1", &code, now)
            .await
            .expect("verify")
            .expect("accepted");
        assert!(matches!(verified, MfaFactorVerification::Totp { .. }));
        // The same step/code cannot be replayed.
        assert!(
            service
                .verify("user-1", &code, now)
                .await
                .expect("replay")
                .is_none()
        );
        // The next step is accepted.
        let later = now + Duration::from_secs(30);
        let next_code =
            generate_totp(&enrollment.secret_base32, TotpConfig::default(), later).expect("next");
        assert!(
            service
                .verify("user-1", &next_code, later)
                .await
                .expect("next")
                .is_some()
        );

        // Recovery codes are single use and normalized.
        let recovery = enrollment.recovery_codes.codes()[0].clone();
        let normalized = recovery.replace('-', "").to_lowercase();
        assert!(matches!(
            service
                .verify("user-1", &normalized, later)
                .await
                .expect("recovery"),
            Some(MfaFactorVerification::RecoveryCode { remaining: 1 })
        ));
        assert!(
            service
                .verify("user-1", &recovery, later)
                .await
                .expect("reused")
                .is_none()
        );
        assert!(
            service
                .verify("user-unknown", &code, now)
                .await
                .expect("unknown")
                .is_none()
        );
        assert!(store.delete("user-1").await.expect("delete"));
        assert!(!service.is_enrolled("user-1").await.expect("deleted"));
        assert!(
            MfaFactorService::new(
                Arc::new(MemoryMfaFactorStore::new()),
                Arc::new(ArctestDummy),
                TotpConfig::default(),
                "bad:issuer"
            )
            .is_err()
        );
    }

    #[derive(Clone)]
    struct ArctestDummy;
    impl TotpSecretProtector for ArctestDummy {
        fn seal(&self, _subject: &str, _plaintext: &str) -> Result<String, AuthError> {
            Ok("sealed".to_owned())
        }
        fn open(
            &self,
            _subject: &str,
            _sealed: &str,
        ) -> Result<sefir_core::Secret<String>, AuthError> {
            Ok(sefir_core::Secret::new("secret".to_owned()))
        }
    }

    #[tokio::test]
    async fn concurrent_step_updates_have_one_winner() {
        let store = Arc::new(MemoryMfaFactorStore::new());
        store
            .create(MfaFactorRecord {
                subject: "user-1".to_owned(),
                sealed_secret: "sealed".to_owned(),
                last_used_step: None,
                recovery_hashes: Vec::new(),
                enrolled_at: 0,
            })
            .await
            .expect("create");
        let (first, second) = tokio::join!(
            store.advance_step("user-1", None, 5),
            store.advance_step("user-1", None, 5)
        );
        assert_eq!(
            [first.expect("one"), second.expect("two")]
                .into_iter()
                .filter(|updated| *updated)
                .count(),
            1
        );
        assert!(
            !store
                .advance_step("user-1", Some(5), 5)
                .await
                .expect("same")
        );
        assert!(
            store
                .advance_step("user-1", Some(5), 6)
                .await
                .expect("newer")
        );
    }
}
