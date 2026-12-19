//! Argon2id password hashing with OWASP-minimum parameters.

use std::time::{Duration, Instant};

use argon2::password_hash::PasswordHasher as _;
use argon2::password_hash::PasswordVerifier as _;
use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::AuthError;

/// Minimum memory cost accepted by [`PasswordHasher::new`] (19 MiB), matching
/// the OWASP Password Storage Cheat Sheet's Argon2id baseline.
pub const MIN_MEMORY_KIB: u32 = 19 * 1024;
/// Minimum iteration count accepted by [`PasswordHasher::new`].
pub const MIN_ITERATIONS: u32 = 2;
/// Minimum output length in bytes accepted by [`PasswordHasher::new`].
pub const MIN_OUTPUT_BYTES: usize = 32;

/// Bounds used by [`PasswordHasher::calibrated`] to tune Argon2id iterations
/// for a target hash duration on the current machine.
///
/// Calibration fixes the memory cost at `memory_kib` and increases the
/// iteration count from [`MIN_ITERATIONS`] up to `max_iterations` until one
/// hash takes at least `target`. If even `max_iterations` stays below the
/// target, the hasher with `max_iterations` is returned; if the minimum
/// parameters already exceed the target, the minimum is kept (never below
/// OWASP minimums). The target is a CPU-time goal, not a security guarantee;
/// calibrate in production's CPU class and re-check after hardware changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Calibration {
    /// Desired minimum duration for one password hash (default 250 ms).
    pub target: Duration,
    /// Fixed memory cost in KiB (default 64 MiB; must be at least 19 MiB).
    pub memory_kib: u32,
    /// Upper bound for the iterations search (default 10; at least 2, at most 100).
    pub max_iterations: u32,
    /// Parallelism lanes (default 1; must be at least 1).
    pub parallelism: u32,
}

impl Default for Argon2Calibration {
    fn default() -> Self {
        Self {
            target: Duration::from_millis(250),
            memory_kib: 64 * 1024,
            max_iterations: 10,
            parallelism: 1,
        }
    }
}

impl Argon2Calibration {
    fn validate(&self) -> Result<(), AuthError> {
        if self.target.is_zero() {
            return Err(AuthError::Config(
                "Argon2 calibration target must be positive".to_owned(),
            ));
        }
        if self.memory_kib < MIN_MEMORY_KIB {
            return Err(AuthError::Config(format!(
                "Argon2 calibration memory_kib must be at least {MIN_MEMORY_KIB} KiB"
            )));
        }
        if self.max_iterations < MIN_ITERATIONS || self.max_iterations > 100 {
            return Err(AuthError::Config(
                "Argon2 calibration max_iterations must be between 2 and 100".to_owned(),
            ));
        }
        if self.parallelism == 0 {
            return Err(AuthError::Config(
                "Argon2 calibration parallelism must be at least 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Argon2id password hasher with timing-normalized verification helpers.
///
/// The default parameters are Argon2id v0x13 with 19 MiB memory, 2 iterations,
/// 1 lane, and a 32-byte output. Tune them upward for your hardware so a single
/// hash takes roughly 250–500 ms, then pass the configured [`Params`] to
/// [`PasswordHasher::new`]. Parameters below the OWASP minimum are rejected.
///
/// Stored PHC strings embed their own parameters, so verification keeps working
/// after you raise the cost; use [`PasswordHasher::needs_rehash`] after a
/// successful login to transparently upgrade old hashes.
///
/// No pepper is required by this type. If you need one, keep it outside the
/// database and rotate it carefully; adding a secret pepper changes every hash.
#[derive(Clone)]
pub struct PasswordHasher {
    argon2: Argon2<'static>,
    params: Params,
    dummy_hash: String,
}

impl std::fmt::Debug for PasswordHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHasher")
            .field("algorithm", &"Argon2id")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl Default for PasswordHasher {
    #[allow(
        clippy::expect_used,
        reason = "infallible: built-in defaults satisfy the constructor invariants"
    )]
    fn default() -> Self {
        Self::new(Params::DEFAULT).expect("Argon2 default parameters meet the minimum policy")
    }
}

impl PasswordHasher {
    /// Creates a hasher with explicit Argon2 parameters.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when memory cost is below 19 MiB,
    /// iterations are below 2, output length is below 32 bytes, or lanes are
    /// zero.
    pub fn new(params: Params) -> Result<Self, AuthError> {
        if params.m_cost() < MIN_MEMORY_KIB {
            return Err(AuthError::Config(format!(
                "Argon2 memory cost must be at least {MIN_MEMORY_KIB} KiB"
            )));
        }
        if params.t_cost() < MIN_ITERATIONS {
            return Err(AuthError::Config(format!(
                "Argon2 iterations must be at least {MIN_ITERATIONS}"
            )));
        }
        if params.p_cost() == 0 {
            return Err(AuthError::Config(
                "Argon2 parallelism must be at least 1".to_owned(),
            ));
        }
        let output_len = params.output_len().unwrap_or(Params::DEFAULT_OUTPUT_LEN);
        if output_len < MIN_OUTPUT_BYTES {
            return Err(AuthError::Config(format!(
                "Argon2 output length must be at least {MIN_OUTPUT_BYTES} bytes"
            )));
        }

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
        // A valid hash used for unknown-user verification to equalize timing.
        let dummy_hash = argon2
            .hash_password(b"sefir-dummy-password-for-timing")
            .map_err(|error| AuthError::Password(error.to_string()))?
            .to_string();

        Ok(Self {
            argon2,
            params,
            dummy_hash,
        })
    }

    /// Hashes a password with a fresh random salt and returns a PHC string.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Password`] if hashing or random salt generation
    /// fails.
    pub fn hash_password(&self, password: &str) -> Result<String, AuthError> {
        self.argon2
            .hash_password(password.as_bytes())
            .map(|hash| hash.to_string())
            .map_err(|error| AuthError::Password(error.to_string()))
    }

    /// Verifies a password against a stored PHC string using the parameters
    /// embedded in that string.
    ///
    /// Returns `Ok(false)` for a wrong password. Returns an error only when the
    /// stored hash is malformed or hashing itself fails. Verification inside
    /// Argon2 uses a constant-time comparison.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Password`] when `stored_hash` is not a valid PHC
    /// string.
    pub fn verify_password(&self, password: &str, stored_hash: &str) -> Result<bool, AuthError> {
        let parsed = PasswordHash::new(stored_hash)
            .map_err(|error| AuthError::Password(error.to_string()))?;
        Ok(self
            .argon2
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    }

    /// Verifies a password when the user may not exist, always performing an
    /// Argon2id computation.
    ///
    /// Pass `None` when the account lookup returned no user; a dummy hash is
    /// verified so the response time does not reveal whether the account exists.
    /// The return value is `false` in that case. Malformed stored hashes also
    /// return `false` after logging a warning.
    #[must_use]
    pub fn verify_or_dummy(&self, password: &str, stored_hash: Option<&str>) -> bool {
        let Some(stored_hash) = stored_hash else {
            let _ = self.verify_password(password, &self.dummy_hash);
            return false;
        };
        match self.verify_password(password, stored_hash) {
            Ok(valid) => valid,
            Err(error) => {
                tracing::warn!(%error, "stored password hash could not be verified");
                false
            }
        }
    }

    /// Returns `true` when a stored hash was produced with weaker parameters
    /// than this hasher's current configuration and should be replaced after
    /// the next successful login.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Password`] when `stored_hash` is not a valid Argon2
    /// PHC string.
    pub fn needs_rehash(&self, stored_hash: &str) -> Result<bool, AuthError> {
        let parsed = PasswordHash::new(stored_hash)
            .map_err(|error| AuthError::Password(error.to_string()))?;
        let stored_params =
            Params::try_from(&parsed).map_err(|error| AuthError::Password(error.to_string()))?;
        let current = &self.params;
        Ok(stored_params.m_cost() < current.m_cost()
            || stored_params.t_cost() < current.t_cost()
            || stored_params.p_cost() < current.p_cost()
            || stored_params
                .output_len()
                .unwrap_or(Params::DEFAULT_OUTPUT_LEN)
                < current.output_len().unwrap_or(Params::DEFAULT_OUTPUT_LEN))
    }

    /// Returns the configured Argon2 parameters.
    #[must_use]
    pub fn params(&self) -> Params {
        self.params.clone()
    }

    /// Calibrates Argon2id parameters for the current CPU using
    /// [`Argon2Calibration::default`] (250 ms target, 64 MiB memory, 1–10
    /// iterations).
    ///
    /// This performs repeated real hashes (potentially up to `max_iterations`),
    /// so call it once at startup, not per request.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid settings or
    /// [`AuthError::Password`] if the measurement hash fails.
    pub fn calibrated_default() -> Result<Self, AuthError> {
        Self::calibrated(Argon2Calibration::default())
    }

    /// Calibrates Argon2id parameters for the current CPU using `settings`.
    ///
    /// Fixes memory at `settings.memory_kib`, then measures one hash for each
    /// iteration count from 2 upward until the measured time reaches
    /// `settings.target` or `settings.max_iterations` is reached. Returns a
    /// hasher with the selected parameters (always at or above OWASP
    /// minimums) and a valid dummy hash.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid settings or
    /// [`AuthError::Password`] if a measurement hash fails.
    pub fn calibrated(settings: Argon2Calibration) -> Result<Self, AuthError> {
        settings.validate()?;
        let mut selected: Option<Params> = None;
        for iterations in MIN_ITERATIONS..=settings.max_iterations {
            let params = Params::new(
                settings.memory_kib,
                iterations,
                settings.parallelism,
                Some(MIN_OUTPUT_BYTES),
            )
            .map_err(|error| AuthError::Config(format!("invalid Argon2 parameters: {error}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
            let start = Instant::now();
            argon2
                .hash_password(b"sefir-argon2-calibration-sample")
                .map_err(|error| AuthError::Password(error.to_string()))?;
            let elapsed = start.elapsed();
            selected = Some(params);
            if elapsed >= settings.target {
                break;
            }
        }
        let params = selected.ok_or_else(|| {
            AuthError::Config("Argon2 calibration produced no parameters".to_owned())
        })?;
        Self::new(params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies_passwords_with_unique_salts() {
        let hasher = PasswordHasher::default();
        let first = hasher
            .hash_password("correct horse battery staple")
            .expect("hash");
        let second = hasher
            .hash_password("correct horse battery staple")
            .expect("hash");

        assert_ne!(first, second, "salts must make hashes unique");
        assert!(first.starts_with("$argon2id$v=19$"));
        assert!(
            hasher
                .verify_password("correct horse battery staple", &first)
                .expect("verify")
        );
        assert!(
            !hasher
                .verify_password("wrong password", &first)
                .expect("verify")
        );
    }

    #[test]
    fn dummy_verification_never_succeeds_and_malformed_hashes_do_not_panic() {
        let hasher = PasswordHasher::default();
        let hash = hasher.hash_password("right").expect("hash");

        assert!(!hasher.verify_or_dummy("right", None));
        assert!(hasher.verify_or_dummy("right", Some(&hash)));
        assert!(!hasher.verify_or_dummy("wrong", Some("not-a-phc-string")));
        assert!(hasher.verify_password("x", "not-a-phc-string").is_err());
    }

    #[test]
    fn weak_parameters_are_rejected() {
        let weak_memory = Params::new(4096, 2, 1, Some(32)).expect("valid params object");
        assert!(matches!(
            PasswordHasher::new(weak_memory),
            Err(AuthError::Config(_))
        ));

        let weak_iterations =
            Params::new(MIN_MEMORY_KIB, 1, 1, Some(32)).expect("valid params object");
        assert!(matches!(
            PasswordHasher::new(weak_iterations),
            Err(AuthError::Config(_))
        ));

        let short_output =
            Params::new(MIN_MEMORY_KIB, MIN_ITERATIONS, 1, Some(16)).expect("valid params object");
        assert!(matches!(
            PasswordHasher::new(short_output),
            Err(AuthError::Config(_))
        ));
    }

    #[test]
    fn calibration_validates_settings_and_returns_bounded_hasher() {
        let defaults = Argon2Calibration::default();
        assert_eq!(defaults.target, Duration::from_millis(250));
        assert_eq!(defaults.memory_kib, 64 * 1024);
        assert_eq!(defaults.max_iterations, 10);
        assert_eq!(defaults.parallelism, 1);

        for invalid in [
            Argon2Calibration {
                target: Duration::ZERO,
                ..defaults
            },
            Argon2Calibration {
                memory_kib: MIN_MEMORY_KIB - 1,
                ..defaults
            },
            Argon2Calibration {
                max_iterations: 1,
                ..defaults
            },
            Argon2Calibration {
                max_iterations: 101,
                ..defaults
            },
            Argon2Calibration {
                parallelism: 0,
                ..defaults
            },
        ] {
            assert!(matches!(
                PasswordHasher::calibrated(invalid),
                Err(AuthError::Config(_))
            ));
        }

        // A tiny target cannot go below the minimum parameters.
        let minimum = PasswordHasher::calibrated(Argon2Calibration {
            target: Duration::from_millis(1),
            memory_kib: MIN_MEMORY_KIB,
            max_iterations: 4,
            parallelism: 1,
        })
        .expect("calibration succeeds");
        let params = minimum.params();
        assert_eq!(params.m_cost(), MIN_MEMORY_KIB);
        assert_eq!(params.t_cost(), MIN_ITERATIONS);
        assert_eq!(params.p_cost(), 1);
        let hash = minimum.hash_password("secret").expect("hash");
        assert!(minimum.verify_password("secret", &hash).expect("verify"));

        // An unreachable target stops at max_iterations instead of looping or
        // failing.
        let bounded = PasswordHasher::calibrated(Argon2Calibration {
            target: Duration::from_secs(3600),
            memory_kib: MIN_MEMORY_KIB,
            max_iterations: 2,
            parallelism: 1,
        })
        .expect("calibration succeeds");
        assert_eq!(bounded.params().t_cost(), 2);
        assert_eq!(bounded.params().m_cost(), MIN_MEMORY_KIB);
    }

    #[test]
    fn needs_rehash_detects_weaker_stored_parameters() {
        let weak = Params::new(MIN_MEMORY_KIB, 2, 1, Some(32)).expect("valid params");
        let strong = Params::new(2 * MIN_MEMORY_KIB, 3, 1, Some(32)).expect("valid params");
        let old_hash = PasswordHasher::new(weak.clone())
            .expect("meets minimum")
            .hash_password("secret")
            .expect("hash");

        let upgraded = PasswordHasher::new(strong).expect("strong hasher");
        assert!(upgraded.needs_rehash(&old_hash).expect("valid hash"));
        assert!(
            !PasswordHasher::new(weak)
                .expect("meets minimum")
                .needs_rehash(&old_hash)
                .expect("valid hash")
        );
        assert!(
            upgraded
                .verify_password("secret", &old_hash)
                .expect("old hash still verifies")
        );
    }
}
