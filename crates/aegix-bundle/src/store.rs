//! Atomic on-disk store for verified content bundles and last-known-good state.

#![deny(unsafe_code)]

use crate::envelope::{
    verify_bundle, verify_bundle_allowing_expired, BundleKind, VerifiedBundle, VerifyContext,
    MAX_ENVELOPE_BYTES,
};
use crate::error::BundleError;
use crate::time_util::{format_timestamp, parse_timestamp};
use crate::trust::TrustStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;

/// On-disk state schema version.
pub const STORE_SCHEMA_VERSION: u32 = 1;

/// Maximum state file size accepted from disk (512 KiB).
pub const MAX_STATE_BYTES: u64 = 512 * 1024;

/// Installed bundle metadata persisted in `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredBundleRecord {
    pub kind: BundleKind,
    pub version: u64,
    pub content_sha256: String,
    pub payload_sha256: String,
    pub envelope_sha256: String,
    pub keyid: String,
    pub min_aegix_version: String,
    pub installed_at: String,
    pub expires_at: String,
    /// Relative filename under `bundles/`.
    pub bundle_file: String,
    /// Previous active version retained as last-known-good rollback copy.
    #[serde(default)]
    pub previous_version: Option<u64>,
    #[serde(default)]
    pub previous_bundle_file: Option<String>,
}

/// Strict `state.json` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreState {
    pub schema_version: u32,
    #[serde(default)]
    pub bundles: BTreeMap<String, StoredBundleRecord>,
}

impl Default for StoreState {
    fn default() -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            bundles: BTreeMap::new(),
        }
    }
}

/// Result of installing a new bundle.
#[derive(Debug, Clone)]
pub struct InstallOutcome {
    pub record: StoredBundleRecord,
    pub previous_version: Option<u64>,
}

/// An active installed bundle together with its verification result.
#[derive(Debug, Clone)]
pub struct LoadedBundle {
    pub record: StoredBundleRecord,
    pub verified: VerifiedBundle,
    pub expired: bool,
}

/// Persistent store for signed content bundles.
#[derive(Debug, Clone)]
pub struct BundleStore {
    root: PathBuf,
}

impl BundleStore {
    /// Wrap a store directory. The directory is created only on install.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Resolve the default store directory.
    ///
    /// Order: `AEGIX_DB_DIR`, `$XDG_DATA_HOME/aegix/db`,
    /// `$HOME/.aegix/db` (or `%USERPROFILE%\.aegix\db`).
    pub fn default_dir() -> Result<PathBuf, BundleError> {
        if let Some(dir) = std::env::var_os("AEGIX_DB_DIR") {
            if !dir.is_empty() {
                return Ok(PathBuf::from(dir));
            }
        }
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Ok(PathBuf::from(xdg).join("aegix").join("db"));
            }
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            if !home.is_empty() {
                return Ok(PathBuf::from(home).join(".aegix").join("db"));
            }
        }
        Err(BundleError::InvalidState(
            "cannot determine default store directory; set AEGIX_DB_DIR".to_string(),
        ))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn state_path(&self) -> PathBuf {
        self.root.join("state.json")
    }

    pub fn bundles_dir(&self) -> PathBuf {
        self.root.join("bundles")
    }

    /// Read and validate `state.json`, or return an empty state if absent.
    pub fn read_state(&self) -> Result<StoreState, BundleError> {
        let path = self.state_path();
        let content = match aegix_core::read_to_string_bounded(&path, MAX_STATE_BYTES) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(StoreState::default())
            }
            Err(source) => return Err(BundleError::IoAt { path, source }),
        };

        let state: StoreState = serde_json::from_str(&content).map_err(|error| {
            BundleError::InvalidState(format!(
                "failed to parse state file '{}': {error}",
                path.display()
            ))
        })?;
        if state.schema_version != STORE_SCHEMA_VERSION {
            return Err(BundleError::InvalidState(format!(
                "unsupported state schema_version {} (expected {STORE_SCHEMA_VERSION})",
                state.schema_version
            )));
        }
        for (key, record) in &state.bundles {
            validate_record(key, record)?;
        }
        Ok(state)
    }

    /// Refuse a bundle that would replay or downgrade an installed version.
    pub fn check_upgrade(
        &self,
        verified: &VerifiedBundle,
    ) -> Result<Option<StoredBundleRecord>, BundleError> {
        let state = self.read_state()?;
        check_rollback(&state, verified)
    }

    /// Verify and install a new bundle atomically.
    ///
    /// All validation (signature, expiry, schema, content hash, monotonic
    /// version) happens before the state pointer moves. The previous active
    /// bundle file is retained as a last-known-good rollback copy.
    pub fn install(
        &self,
        verified: &VerifiedBundle,
        raw_envelope: &[u8],
        now: OffsetDateTime,
    ) -> Result<InstallOutcome, BundleError> {
        if raw_envelope.len() as u64 > MAX_ENVELOPE_BYTES {
            return Err(BundleError::TooLarge {
                what: "bundle envelope",
                actual: raw_envelope.len() as u64,
                limit: MAX_ENVELOPE_BYTES,
            });
        }
        if now >= verified.expires_at {
            return Err(BundleError::Expired {
                expires_at: format_timestamp(verified.expires_at),
                now: format_timestamp(now),
            });
        }
        let actual_envelope_hash = sha256_hex(raw_envelope);
        if actual_envelope_hash != verified.envelope_sha256 {
            return Err(BundleError::RecordMismatch {
                kind: verified.kind.as_str().to_string(),
                detail: format!(
                    "verified envelope hash {} does not match supplied bytes {}",
                    verified.envelope_sha256, actual_envelope_hash
                ),
            });
        }

        let mut state = self.read_state()?;
        let existing = check_rollback(&state, verified)?;
        self.ensure_store_dirs()?;

        let file_name = expected_bundle_file(verified.kind, verified.version);
        let target_path = self.bundles_dir().join(&file_name);

        match fs::symlink_metadata(&target_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                aegix_core::safe_fs::remove_symlink(&target_path).map_err(|source| {
                    BundleError::IoAt {
                        path: target_path.clone(),
                        source,
                    }
                })?;
            }
            Ok(meta) if meta.file_type().is_dir() => {
                return Err(BundleError::InvalidState(format!(
                    "bundle destination '{}' is a directory",
                    target_path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(BundleError::IoAt {
                    path: target_path,
                    source,
                })
            }
        }

        let temp_bundle = unique_temp_path(&self.bundles_dir(), "bundle");
        write_new_file_synced(&temp_bundle, raw_envelope)?;
        if let Err(source) = aegix_core::safe_fs::replace_file(&temp_bundle, &target_path) {
            let _ = fs::remove_file(&temp_bundle);
            return Err(BundleError::IoAt {
                path: target_path,
                source,
            });
        }
        sync_dir_best_effort(&self.bundles_dir());

        let record = StoredBundleRecord {
            kind: verified.kind,
            version: verified.version,
            content_sha256: verified.content_sha256.clone(),
            payload_sha256: verified.payload_sha256.clone(),
            envelope_sha256: verified.envelope_sha256.clone(),
            keyid: verified.keyid.clone(),
            min_aegix_version: verified.min_aegix_version.clone(),
            installed_at: format_timestamp(now),
            expires_at: format_timestamp(verified.expires_at),
            bundle_file: file_name,
            previous_version: existing.as_ref().map(|record| record.version),
            previous_bundle_file: existing.as_ref().map(|record| record.bundle_file.clone()),
        };
        let previous_version = existing.as_ref().map(|record| record.version);
        state
            .bundles
            .insert(verified.kind.as_str().to_string(), record.clone());
        self.write_state(&state)?;

        // Keep only the active and immediately previous bundle files.
        if let Some(previous) = existing {
            if let Some(old_previous) = previous.previous_bundle_file {
                if old_previous != record.bundle_file
                    && old_previous != previous.bundle_file
                    && is_safe_bundle_file_name(&old_previous)
                {
                    let _ = fs::remove_file(self.bundles_dir().join(old_previous));
                }
            }
        }

        Ok(InstallOutcome {
            record,
            previous_version,
        })
    }

    /// Read the raw active envelope for `kind`, checking its stored hash.
    pub fn active_envelope(
        &self,
        kind: BundleKind,
    ) -> Result<Option<(StoredBundleRecord, Vec<u8>)>, BundleError> {
        let state = self.read_state()?;
        let Some(record) = state.bundles.get(kind.as_str()).cloned() else {
            return Ok(None);
        };
        let path = self.bundles_dir().join(&record.bundle_file);
        let bytes =
            aegix_core::read_bytes_bounded(&path, MAX_ENVELOPE_BYTES).map_err(|source| {
                BundleError::IoAt {
                    path: path.clone(),
                    source,
                }
            })?;
        let actual = sha256_hex(&bytes);
        if actual != record.envelope_sha256 {
            return Err(BundleError::RecordMismatch {
                kind: kind.as_str().to_string(),
                detail: format!(
                    "stored envelope hash mismatch: expected {}, calculated {}",
                    record.envelope_sha256, actual
                ),
            });
        }
        Ok(Some((record, bytes)))
    }

    /// Load and re-verify the active bundle for `kind`.
    ///
    /// With `allow_expired = true`, an expired but properly signed bundle is
    /// returned with `LoadedBundle::expired` set so scanners can keep using
    /// last-known-good advisories while warning the operator.
    pub fn load_active_verified(
        &self,
        kind: BundleKind,
        trust: &TrustStore,
        ctx: &VerifyContext<'_>,
        allow_expired: bool,
    ) -> Result<Option<LoadedBundle>, BundleError> {
        let Some((record, bytes)) = self.active_envelope(kind)? else {
            return Ok(None);
        };
        let verified = if allow_expired {
            verify_bundle_allowing_expired(&bytes, trust, ctx)?
        } else {
            verify_bundle(&bytes, trust, ctx)?
        };
        if verified.kind != record.kind
            || verified.version != record.version
            || verified.content_sha256 != record.content_sha256
            || verified.payload_sha256 != record.payload_sha256
            || verified.envelope_sha256 != record.envelope_sha256
            || verified.keyid != record.keyid
            || verified.min_aegix_version != record.min_aegix_version
            || format_timestamp(verified.expires_at) != record.expires_at
        {
            return Err(BundleError::RecordMismatch {
                kind: kind.as_str().to_string(),
                detail: "active bundle metadata does not match state.json".to_string(),
            });
        }
        let expired = verified.is_expired_at(ctx.now);
        Ok(Some(LoadedBundle {
            record,
            verified,
            expired,
        }))
    }

    fn ensure_store_dirs(&self) -> Result<(), BundleError> {
        ensure_real_dir(&self.root)?;
        ensure_real_dir(&self.bundles_dir())
    }

    fn write_state(&self, state: &StoreState) -> Result<(), BundleError> {
        let bytes = serde_json::to_vec_pretty(state)?;
        let temp = unique_temp_path(&self.root, "state");
        write_new_file_synced(&temp, &bytes)?;
        let target = self.state_path();
        if let Err(source) = aegix_core::safe_fs::replace_file(&temp, &target) {
            let _ = fs::remove_file(&temp);
            return Err(BundleError::IoAt {
                path: target,
                source,
            });
        }
        sync_dir_best_effort(&self.root);
        Ok(())
    }
}

fn check_rollback(
    state: &StoreState,
    verified: &VerifiedBundle,
) -> Result<Option<StoredBundleRecord>, BundleError> {
    let existing = state.bundles.get(verified.kind.as_str()).cloned();
    if let Some(record) = &existing {
        if verified.version <= record.version {
            return Err(BundleError::RollbackRejected {
                kind: verified.kind.as_str().to_string(),
                incoming: verified.version,
                installed: record.version,
            });
        }
    }
    Ok(existing)
}

fn ensure_real_dir(path: &Path) -> Result<(), BundleError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BundleError::InvalidState(format!(
                    "refusing to use symlinked store directory '{}'",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(BundleError::InvalidState(format!(
                    "store path '{}' is not a directory",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|source| BundleError::IoAt {
                path: path.to_path_buf(),
                source,
            })?;
            let meta = fs::symlink_metadata(path).map_err(|source| BundleError::IoAt {
                path: path.to_path_buf(),
                source,
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(BundleError::InvalidState(format!(
                    "store path '{}' is not a real directory after creation",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(source) => Err(BundleError::IoAt {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn validate_record(key: &str, record: &StoredBundleRecord) -> Result<(), BundleError> {
    if key != record.kind.as_str() {
        return Err(BundleError::InvalidState(format!(
            "state key '{key}' does not match record kind '{}'",
            record.kind
        )));
    }
    if record.version == 0 {
        return Err(BundleError::InvalidState(format!(
            "record for '{key}' has version 0"
        )));
    }
    for (field, value) in [
        ("content_sha256", &record.content_sha256),
        ("payload_sha256", &record.payload_sha256),
        ("envelope_sha256", &record.envelope_sha256),
    ] {
        if !is_sha256_hex(value) {
            return Err(BundleError::InvalidState(format!(
                "record for '{key}' has invalid {field}"
            )));
        }
    }
    if record.keyid.is_empty() || record.keyid.len() > 128 {
        return Err(BundleError::InvalidState(format!(
            "record for '{key}' has invalid keyid"
        )));
    }
    if semver::Version::parse(&record.min_aegix_version).is_err() {
        return Err(BundleError::InvalidState(format!(
            "record for '{key}' has invalid min_aegix_version"
        )));
    }
    parse_timestamp("installed_at", &record.installed_at)
        .map_err(|error| BundleError::InvalidState(error.to_string()))?;
    parse_timestamp("expires_at", &record.expires_at)
        .map_err(|error| BundleError::InvalidState(error.to_string()))?;
    let expected = expected_bundle_file(record.kind, record.version);
    if record.bundle_file != expected {
        return Err(BundleError::InvalidState(format!(
            "record for '{key}' has unexpected bundle_file '{}'",
            record.bundle_file
        )));
    }
    match (&record.previous_version, &record.previous_bundle_file) {
        (Some(version), Some(file)) => {
            if *version == 0 || *version >= record.version {
                return Err(BundleError::InvalidState(format!(
                    "record for '{key}' has invalid previous_version {version}"
                )));
            }
            if *file != expected_bundle_file(record.kind, *version)
                || !is_safe_bundle_file_name(file)
            {
                return Err(BundleError::InvalidState(format!(
                    "record for '{key}' has invalid previous_bundle_file '{file}'"
                )));
            }
        }
        (None, None) => {}
        _ => {
            return Err(BundleError::InvalidState(format!(
                "record for '{key}' has inconsistent previous_* fields"
            )));
        }
    }
    Ok(())
}

fn expected_bundle_file(kind: BundleKind, version: u64) -> String {
    format!("{}-v{}.dsse.json", kind.as_str(), version)
}

fn is_safe_bundle_file_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.ends_with(".dsse.json")
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn unique_temp_path(dir: &Path, prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    dir.join(format!(".{prefix}.tmp-{}-{nanos}", std::process::id()))
}

fn write_new_file_synced(path: &Path, bytes: &[u8]) -> Result<(), BundleError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|source| BundleError::IoAt {
            path: path.to_path_buf(),
            source,
        })?;
    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(BundleError::IoAt {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    aegix_core::hex_lower(digest.as_slice())
}
