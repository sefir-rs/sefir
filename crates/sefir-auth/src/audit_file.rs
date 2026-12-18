//! Durable, tamper-evident JSON Lines audit sink with an HMAC-SHA256 chain.
//!
//! Each line contains the event, a sequence number, the previous HMAC, and the
//! current HMAC over `domain || seq || prev_hmac || canonical_event_json`.
//! Editing, reordering, or removing a non-tail line breaks verification.
//! Removing the tail of the file is only detectable by anchoring the reported
//! `last_seq`/`last_hmac` somewhere outside the file (for example a metrics
//! gauge or external log). Files are created with `0600` permissions on Unix.
//! The HMAC key is wrapped in [`Secret`] and never logged.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sefir_core::Secret;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::audit::{AuditEvent, AuditSink};
use crate::crypto::random_token;
use crate::error::AuthError;

const GENESIS_CHAIN: &str = "genesis-v1";
const RECORD_DOMAIN: &[u8] = b"sefir-audit-record-v1\n";
const MIN_KEY_BYTES: usize = 32;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AuditLine {
    seq: u64,
    event: AuditEvent,
    prev_hmac: String,
    hmac: String,
}

/// Result of verifying an audit file chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFileReport {
    /// Number of verified records.
    pub records: u64,
    /// Sequence number of the last record, or `None` for an empty file.
    pub last_seq: Option<u64>,
    /// HMAC of the last record, suitable for external anchoring, or `None`.
    pub last_hmac: Option<String>,
}

struct Inner {
    path: PathBuf,
    key: Secret<Vec<u8>>,
    state: Mutex<State>,
}

struct State {
    file: File,
    next_seq: u64,
    prev_hmac: String,
    records: u64,
    failure: Option<String>,
}

/// Durable audit sink writing append-only, HMAC-chained JSON Lines.
///
/// `open(path, key)` verifies any existing file before appending and refuses
/// to open a corrupted chain. `record` is synchronous, appends one line, and
/// `sync_data()` flushes it to disk; after a write failure the sink marks
/// itself unhealthy and drops further records instead of appending after a
/// possible partial line. Inspect [`FileAuditSink::is_healthy`],
/// [`FileAuditSink::last_error`], and [`FileAuditSink::records_written`] for
/// health/metrics. Clones share the same file and lock.
#[derive(Clone)]
pub struct FileAuditSink {
    inner: Arc<Inner>,
}

impl fmt::Debug for FileAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("FileAuditSink")
            .field("path", &self.inner.path)
            .field("records_written", &state.records)
            .field("healthy", &state.failure.is_none())
            .finish()
    }
}

impl FileAuditSink {
    /// Generates a random HMAC key (32 random bytes, base64url encoded) wrapped
    /// in [`Secret`]. Store it in a secret manager or KMS.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] if secure randomness fails.
    pub fn generate_key() -> Result<Secret<String>, AuthError> {
        Ok(Secret::new(random_token(32)?))
    }

    /// Opens or creates the audit file, verifies its existing HMAC chain, and
    /// prepares it for appending. `key` must be at least 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for a short key or [`AuthError::Store`]
    /// when the file cannot be read/created or an existing line fails chain or
    /// HMAC verification.
    pub fn open(path: impl AsRef<Path>, key: Secret<String>) -> Result<Self, AuthError> {
        let path = path.as_ref().to_path_buf();
        let key_bytes = key.expose_secret().as_bytes().to_vec();
        if key_bytes.len() < MIN_KEY_BYTES {
            return Err(AuthError::Config(format!(
                "audit HMAC key must be at least {MIN_KEY_BYTES} bytes"
            )));
        }

        let (records, next_seq, prev_hmac) = if path.exists() {
            let report = verify_file_inner(&path, &key_bytes)?;
            (
                report.records,
                report.last_seq.unwrap_or(0).saturating_add(1),
                report.last_hmac.unwrap_or_else(|| GENESIS_CHAIN.to_owned()),
            )
        } else {
            (0, 1, GENESIS_CHAIN.to_owned())
        };

        let mut options = OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|error| AuthError::Store(format!("could not open audit file: {error}")))?;

        Ok(Self {
            inner: Arc::new(Inner {
                path,
                key: Secret::new(key_bytes),
                state: Mutex::new(State {
                    file,
                    next_seq,
                    prev_hmac,
                    records,
                    failure: None,
                }),
            }),
        })
    }

    /// Returns `true` while the sink has not encountered a write failure.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.lock().failure.is_none()
    }

    /// Returns the last write/serialization failure, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<String> {
        self.lock().failure.clone()
    }

    /// Number of records written/verified in this process view.
    #[must_use]
    pub fn records_written(&self) -> u64 {
        self.lock().records
    }

    /// Path of the audit file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Verifies an audit file independently of any open sink and returns its
    /// record count and tail anchor.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for a short key or [`AuthError::Store`]
    /// when the file cannot be read or any line fails verification.
    pub fn verify_file(
        path: impl AsRef<Path>,
        key: &Secret<String>,
    ) -> Result<AuditFileReport, AuthError> {
        let key_bytes = key.expose_secret().as_bytes();
        if key_bytes.len() < MIN_KEY_BYTES {
            return Err(AuthError::Config(format!(
                "audit HMAC key must be at least {MIN_KEY_BYTES} bytes"
            )));
        }
        verify_file_inner(path.as_ref(), key_bytes)
    }

    /// Re-signs an existing audit file under `new_key` with an atomic
    /// temp-file-and-rename rewrite.
    ///
    /// The old chain is fully verified with `old_key` before any output is
    /// produced; every record keeps its sequence number and event payload and
    /// gets recomputed `prev_hmac`/`hmac` values under `new_key`. On any error
    /// the original file is left untouched and the temporary file is removed.
    ///
    /// Stop writers (or rotate during a maintenance window) before calling
    /// this: a writer appending with the old key after verification would not
    /// be part of the rewritten chain. Open sinks must be reopened with
    /// `new_key` after rotation.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for a short key and [`AuthError::Store`]
    /// when the file is missing, fails old-chain verification, or cannot be
    /// rewritten/renamed.
    pub fn rotate_key(
        path: impl AsRef<Path>,
        old_key: &Secret<String>,
        new_key: &Secret<String>,
    ) -> Result<AuditFileReport, AuthError> {
        let path = path.as_ref();
        let old_bytes = old_key.expose_secret().as_bytes();
        let new_bytes = new_key.expose_secret().as_bytes();
        if old_bytes.len() < MIN_KEY_BYTES || new_bytes.len() < MIN_KEY_BYTES {
            return Err(AuthError::Config(format!(
                "audit HMAC key must be at least {MIN_KEY_BYTES} bytes"
            )));
        }

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("audit.jsonl");
        let temp_path = parent.join(format!(".{file_name}.rotate-{}", random_token(8)?));
        let result = (|| -> Result<AuditFileReport, AuthError> {
            let source = File::open(path)
                .map_err(|error| AuthError::Store(format!("could not open audit file: {error}")))?;
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut output = options.open(&temp_path).map_err(|error| {
                AuthError::Store(format!("could not create rotated audit file: {error}"))
            })?;

            let mut expected_seq: u64 = 1;
            let mut old_prev = GENESIS_CHAIN.to_owned();
            let mut new_prev = GENESIS_CHAIN.to_owned();
            let mut records: u64 = 0;
            let mut last_seq = None;
            let mut last_hmac = None;
            let reader = BufReader::new(source);
            for (index, line) in reader.lines().enumerate() {
                let line_number = index + 1;
                let line = line.map_err(|error| {
                    AuthError::Store(format!(
                        "audit file read failed at line {line_number}: {error}"
                    ))
                })?;
                if line.trim().is_empty() {
                    return Err(AuthError::Store(format!(
                        "audit file integrity check failed at line {line_number}"
                    )));
                }
                let parsed: AuditLine = serde_json::from_str(&line).map_err(|_| {
                    AuthError::Store(format!(
                        "audit file integrity check failed at line {line_number}"
                    ))
                })?;
                let expected_old =
                    compute_hmac(old_bytes, parsed.seq, &parsed.prev_hmac, &parsed.event).map_err(
                        |_| {
                            AuthError::Store(format!(
                                "audit file integrity check failed at line {line_number}"
                            ))
                        },
                    )?;
                let old_ok = bool::from(expected_old.as_bytes().ct_eq(parsed.hmac.as_bytes()));
                if parsed.seq != expected_seq || parsed.prev_hmac != old_prev || !old_ok {
                    return Err(AuthError::Store(format!(
                        "audit file integrity check failed at line {line_number}"
                    )));
                }
                let new_hmac = compute_hmac(new_bytes, parsed.seq, &new_prev, &parsed.event)?;
                let rotated = AuditLine {
                    seq: parsed.seq,
                    event: parsed.event,
                    prev_hmac: new_prev.clone(),
                    hmac: new_hmac.clone(),
                };
                let mut encoded = serde_json::to_vec(&rotated).map_err(|error| {
                    AuthError::Store(format!("audit event could not be serialized: {error}"))
                })?;
                encoded.push(b'\n');
                output.write_all(&encoded).map_err(|error| {
                    AuthError::Store(format!("rotated audit file write failed: {error}"))
                })?;
                expected_seq = expected_seq.saturating_add(1);
                old_prev = expected_old;
                new_prev = new_hmac.clone();
                records = records.saturating_add(1);
                last_seq = Some(parsed.seq);
                last_hmac = Some(new_hmac);
            }
            output.sync_data().map_err(|error| {
                AuthError::Store(format!("rotated audit file sync failed: {error}"))
            })?;
            drop(output);
            std::fs::rename(&temp_path, path).map_err(|error| {
                AuthError::Store(format!("rotated audit file rename failed: {error}"))
            })?;
            if let Ok(directory) = File::open(parent) {
                let _ = directory.sync_all();
            }
            Ok(AuditFileReport {
                records,
                last_seq,
                last_hmac,
            })
        })();

        if result.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        result
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, event: AuditEvent) {
        let mut state = self.lock();
        if state.failure.is_some() {
            return;
        }
        let seq = state.next_seq;
        let line = match compute_hmac(
            self.inner.key.expose_secret(),
            seq,
            &state.prev_hmac,
            &event,
        ) {
            Ok(hmac) => AuditLine {
                seq,
                event,
                prev_hmac: state.prev_hmac.clone(),
                hmac,
            },
            Err(error) => {
                let message = error.to_string();
                tracing::error!(%message, "audit record could not be authenticated");
                state.failure = Some(message);
                return;
            }
        };
        let mut encoded = match serde_json::to_vec(&line) {
            Ok(bytes) => bytes,
            Err(error) => {
                let message = format!("audit event could not be serialized: {error}");
                tracing::error!(%message, "audit record could not be serialized");
                state.failure = Some(message);
                return;
            }
        };
        encoded.push(b'\n');
        if let Err(error) = state
            .file
            .write_all(&encoded)
            .and_then(|()| state.file.sync_data())
        {
            let message = format!("audit file write failed: {error}");
            tracing::error!(%message, "durable audit record could not be persisted");
            state.failure = Some(message);
            return;
        }
        state.prev_hmac = line.hmac;
        state.next_seq = seq.saturating_add(1);
        state.records = state.records.saturating_add(1);
    }
}

fn verify_file_inner(path: &Path, key: &[u8]) -> Result<AuditFileReport, AuthError> {
    let file = File::open(path)
        .map_err(|error| AuthError::Store(format!("could not open audit file: {error}")))?;
    let reader = BufReader::new(file);
    let mut expected_seq: u64 = 1;
    let mut expected_prev = GENESIS_CHAIN.to_owned();
    let mut records: u64 = 0;
    let mut last_seq = None;
    let mut last_hmac = None;

    for (index, line) in reader.lines().enumerate() {
        let line_number = index + 1;
        let line = line.map_err(|error| {
            AuthError::Store(format!(
                "audit file read failed at line {line_number}: {error}"
            ))
        })?;
        if line.trim().is_empty() {
            return Err(AuthError::Store(format!(
                "audit file integrity check failed at line {line_number}"
            )));
        }
        let parsed: AuditLine = serde_json::from_str(&line).map_err(|_| {
            AuthError::Store(format!(
                "audit file integrity check failed at line {line_number}"
            ))
        })?;
        let expected_hmac = compute_hmac(key, parsed.seq, &parsed.prev_hmac, &parsed.event)
            .map_err(|_| {
                AuthError::Store(format!(
                    "audit file integrity check failed at line {line_number}"
                ))
            })?;
        let hmac_ok = bool::from(expected_hmac.as_bytes().ct_eq(parsed.hmac.as_bytes()));
        if parsed.seq != expected_seq || parsed.prev_hmac != expected_prev || !hmac_ok {
            return Err(AuthError::Store(format!(
                "audit file integrity check failed at line {line_number}"
            )));
        }
        expected_seq = expected_seq.saturating_add(1);
        expected_prev = expected_hmac;
        records = records.saturating_add(1);
        last_seq = Some(parsed.seq);
        last_hmac = Some(parsed.hmac);
    }

    Ok(AuditFileReport {
        records,
        last_seq,
        last_hmac,
    })
}

fn compute_hmac(
    key: &[u8],
    seq: u64,
    prev_hmac: &str,
    event: &AuditEvent,
) -> Result<String, AuthError> {
    let event_json = serde_json::to_vec(event)
        .map_err(|_| AuthError::Store("audit event could not be serialized".to_owned()))?;
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| AuthError::Store("audit HMAC key was rejected".to_owned()))?;
    mac.update(RECORD_DOMAIN);
    mac.update(&seq.to_be_bytes());
    mac.update(b"\n");
    mac.update(prev_hmac.as_bytes());
    mac.update(b"\n");
    mac.update(&event_json);
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditAction, AuditOutcome};

    fn temp_path() -> PathBuf {
        let name = format!("sefir-audit-{}.jsonl", random_token(12).expect("token"));
        std::env::temp_dir().join(name)
    }

    fn event(action: AuditAction, reason: &str) -> AuditEvent {
        AuditEvent::new(action, AuditOutcome::Success)
            .with_subject("user-1")
            .with_reason(reason)
            .with_timestamp(1_700_000_000)
    }

    #[test]
    fn appends_chains_and_verifies_existing_files() {
        let path = temp_path();
        let key = FileAuditSink::generate_key().expect("key");
        assert_ne!(
            key.expose_secret(),
            FileAuditSink::generate_key().expect("key").expose_secret()
        );
        {
            let sink = FileAuditSink::open(&path, key.clone()).expect("open");
            assert!(sink.is_healthy());
            assert_eq!(sink.records_written(), 0);
            sink.record(event(AuditAction::LoginSucceeded, "first"));
            sink.record(event(AuditAction::LoginFailed, "second"));
            assert_eq!(sink.records_written(), 2);
            assert!(!format!("{sink:?}").contains(key.expose_secret()));
        }
        let report = FileAuditSink::verify_file(&path, &key).expect("verify");
        assert_eq!(report.records, 2);
        assert_eq!(report.last_seq, Some(2));
        assert!(report.last_hmac.is_some());

        {
            let sink = FileAuditSink::open(&path, key.clone()).expect("reopen");
            assert_eq!(sink.records_written(), 2);
            sink.record(event(AuditAction::Logout, "third"));
            assert_eq!(sink.records_written(), 3);
        }
        let report = FileAuditSink::verify_file(&path, &key).expect("verify");
        assert_eq!(report.records, 3);
        assert_eq!(report.last_seq, Some(3));
        let contents = std::fs::read_to_string(&path).expect("read");
        assert_eq!(contents.lines().count(), 3);
        assert!(contents.contains("login_succeeded"));
        assert!(!contents.contains(&key.expose_secret().to_owned()));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tampering_reordering_and_wrong_keys_are_detected() {
        let path = temp_path();
        let key = FileAuditSink::generate_key().expect("key");
        let sink = FileAuditSink::open(&path, key.clone()).expect("open");
        sink.record(event(AuditAction::LoginSucceeded, "one"));
        sink.record(event(AuditAction::LoginFailed, "two"));
        sink.record(event(AuditAction::Logout, "three"));
        drop(sink);

        let original_report = FileAuditSink::verify_file(&path, &key).expect("initial verify");
        assert_eq!(original_report.records, 3);
        let wrong_key = FileAuditSink::generate_key().expect("key");
        assert!(matches!(
            FileAuditSink::verify_file(&path, &wrong_key),
            Err(AuthError::Store(_))
        ));
        assert!(FileAuditSink::open(&path, wrong_key).is_err());

        let original = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = original.lines().collect();

        // Reorder records.
        let reordered = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]);
        std::fs::write(&path, reordered).expect("write");
        assert!(FileAuditSink::open(&path, key.clone()).is_err());

        // Remove a middle line.
        let removed = format!("{}\n{}\n", lines[0], lines[2]);
        std::fs::write(&path, removed).expect("write");
        assert!(FileAuditSink::verify_file(&path, &key).is_err());

        // Edit one event.
        let tampered = original.replacen("login_succeeded", "login_failed", 1);
        std::fs::write(&path, tampered).expect("write");
        assert!(FileAuditSink::verify_file(&path, &key).is_err());

        // Truncated tail remains internally valid; external anchoring catches it.
        let truncated = format!("{}\n", lines[0]);
        std::fs::write(&path, truncated).expect("write");
        let report = FileAuditSink::verify_file(&path, &key).expect("valid prefix");
        assert_eq!(report.records, 1);
        assert_eq!(report.last_seq, Some(1));
        assert_ne!(report.last_hmac, original_report.last_hmac);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn invalid_keys_and_missing_files_are_rejected() {
        let path = temp_path();
        assert!(matches!(
            FileAuditSink::open(&path, Secret::new("short".to_owned())),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            FileAuditSink::verify_file(&path, &Secret::new("short".to_owned())),
            Err(AuthError::Config(_))
        ));
        let key = FileAuditSink::generate_key().expect("key");
        assert!(FileAuditSink::verify_file(&path, &key).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn concurrent_records_keep_the_chain_valid() {
        let path = temp_path();
        let key = FileAuditSink::generate_key().expect("key");
        let sink = FileAuditSink::open(&path, key.clone()).expect("open");
        let mut threads = Vec::new();
        for index in 0..4 {
            let sink = sink.clone();
            threads.push(std::thread::spawn(move || {
                for step in 0..10 {
                    sink.record(event(
                        AuditAction::AuthenticationSucceeded,
                        &format!("t{index}-{step}"),
                    ));
                }
            }));
        }
        for thread in threads {
            thread.join().expect("thread");
        }
        assert_eq!(sink.records_written(), 40);
        let report = FileAuditSink::verify_file(&path, &key).expect("verify");
        assert_eq!(report.records, 40);
        assert_eq!(report.last_seq, Some(40));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn key_rotation_resigns_chain_atomically_and_rejects_bad_old_key() {
        let path = temp_path();
        let old_key = FileAuditSink::generate_key().expect("old key");
        let new_key = FileAuditSink::generate_key().expect("new key");
        {
            let sink = FileAuditSink::open(&path, old_key.clone()).expect("open");
            sink.record(event(AuditAction::LoginSucceeded, "one"));
            sink.record(event(AuditAction::LoginFailed, "two"));
            sink.record(event(AuditAction::Logout, "three"));
        }
        let before = FileAuditSink::verify_file(&path, &old_key).expect("verify old");

        // Wrong old key fails and leaves the file untouched.
        let wrong = FileAuditSink::generate_key().expect("wrong key");
        assert!(FileAuditSink::rotate_key(&path, &wrong, &new_key).is_err());
        assert_eq!(
            FileAuditSink::verify_file(&path, &old_key).expect("still old"),
            before
        );

        let after = FileAuditSink::rotate_key(&path, &old_key, &new_key).expect("rotate");
        assert_eq!(after.records, 3);
        assert_eq!(after.last_seq, Some(3));
        assert_ne!(after.last_hmac, before.last_hmac);
        assert!(FileAuditSink::verify_file(&path, &old_key).is_err());
        assert_eq!(
            FileAuditSink::verify_file(&path, &new_key).expect("verify new"),
            after
        );
        let contents = std::fs::read_to_string(&path).expect("read");
        assert!(contents.contains("login_succeeded"));
        assert!(contents.contains("\"reason\":\"two\""));
        assert!(!contents.contains(&new_key.expose_secret().to_owned()));

        // Appending with the new key continues the re-signed chain.
        {
            let sink = FileAuditSink::open(&path, new_key.clone()).expect("reopen new");
            sink.record(event(AuditAction::RefreshRotated, "four"));
        }
        let appended = FileAuditSink::verify_file(&path, &new_key).expect("verify append");
        assert_eq!(appended.records, 4);
        assert_eq!(appended.last_seq, Some(4));

        assert!(matches!(
            FileAuditSink::rotate_key(&path, &new_key, &Secret::new("short".to_owned())),
            Err(AuthError::Config(_))
        ));
        assert!(FileAuditSink::rotate_key(&path, &new_key, &new_key).is_ok());
        let _ = std::fs::remove_file(&path);
    }
}
