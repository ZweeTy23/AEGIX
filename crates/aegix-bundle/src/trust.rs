//! Pinned root trust store for content bundles.
//!
//! The production root key(s) are compiled into the binary. An explicit
//! keyring override exists for private/air-gapped deployments and tests; it
//! replaces the compiled roots rather than silently adding to them.
//!
//! Rotation is an overlap: ship a binary that trusts both the current and the
//! next public key, switch bundle signing to the next key, then ship a binary
//! that removes or revokes the old key. Revocation is either a `"revoked":
//! true` entry in the compiled/override keyring or removal from a subsequent
//! binary release.

#![deny(unsafe_code)]

use crate::error::BundleError;
use base64::prelude::*;
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::path::Path;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Maximum keyring JSON document size accepted from a file (256 KiB).
pub const MAX_KEYRING_BYTES: u64 = 256 * 1024;

/// Maximum number of trusted keys accepted in a keyring.
pub const MAX_TRUSTED_KEYS: usize = 32;

/// Key identifier of the compiled production bundle root.
pub const PINNED_ROOT_KEY_ID: &str = "aegix-bundle-root-2026a";

/// Public key identity compiled into this release. The matching private key
/// is intentionally not in the repository; signing happens offline/CI-side.
const PINNED_ROOT_PUBLIC_KEY: &str = "ZtAFWLEaVK8c9e0WBJfz4xnJTC5fuYgvCuYfC3gVRtQ=";

/// Signature algorithm accepted for bundle root keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgorithm {
    Ed25519,
}

/// One trusted bundle root public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub keyid: String,
    pub algorithm: KeyAlgorithm,
    /// Base64-encoded 32-byte raw Ed25519 public key.
    pub public_key: String,
    /// Optional RFC 3339 start of the key validity window.
    #[serde(default)]
    pub not_before: Option<String>,
    /// Optional RFC 3339 end of the key validity window.
    #[serde(default)]
    pub not_after: Option<String>,
    /// Explicit revocation flag carried in an operator/compiled keyring.
    #[serde(default)]
    pub revoked: bool,
}

/// Strict JSON keyring document.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyringFile {
    schema_version: u32,
    keys: Vec<TrustedKey>,
}

#[derive(Debug, Clone)]
struct ValidatedKey {
    meta: TrustedKey,
    public_key: [u8; 32],
    not_before: Option<OffsetDateTime>,
    not_after: Option<OffsetDateTime>,
}

/// Trusted root keys used to verify content bundle signatures.
#[derive(Debug, Clone)]
pub struct TrustStore {
    keys: Vec<ValidatedKey>,
}

impl TrustStore {
    /// Return the compiled trust store containing the pinned production key.
    pub fn builtin() -> Self {
        let key = TrustedKey {
            keyid: PINNED_ROOT_KEY_ID.to_string(),
            algorithm: KeyAlgorithm::Ed25519,
            public_key: PINNED_ROOT_PUBLIC_KEY.to_string(),
            not_before: Some("2026-01-01T00:00:00Z".to_string()),
            not_after: Some("2031-01-01T00:00:00Z".to_string()),
            revoked: false,
        };
        Self::from_keys(vec![key]).expect("compiled pinned bundle root key must be valid")
    }

    /// Load the default trust store, applying an explicit keyring override
    /// (argument first, then `AEGIX_BUNDLE_KEYRING`) when present.
    pub fn load(keyring_override: Option<&Path>) -> Result<Self, BundleError> {
        if let Some(path) = keyring_override {
            return Self::from_keyring_file(path);
        }
        if let Some(path) = std::env::var_os("AEGIX_BUNDLE_KEYRING") {
            if !path.is_empty() {
                return Self::from_keyring_file(Path::new(&path));
            }
        }
        Ok(Self::builtin())
    }

    /// Parse a strict keyring JSON document.
    pub fn from_json_str(json: &str) -> Result<Self, BundleError> {
        if json.len() as u64 > MAX_KEYRING_BYTES {
            return Err(BundleError::TooLarge {
                what: "trusted keyring document",
                actual: json.len() as u64,
                limit: MAX_KEYRING_BYTES,
            });
        }
        let keyring: KeyringFile = serde_json::from_str(json)?;
        if keyring.schema_version != 1 {
            return Err(BundleError::InvalidTrustStore(format!(
                "unsupported keyring schema_version {}",
                keyring.schema_version
            )));
        }
        Self::from_keys(keyring.keys)
    }

    /// Load a strict keyring JSON document from a bounded, non-symlink file.
    pub fn from_keyring_file(path: &Path) -> Result<Self, BundleError> {
        let content =
            aegix_core::read_to_string_bounded(path, MAX_KEYRING_BYTES).map_err(|source| {
                BundleError::IoAt {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
        Self::from_json_str(&content)
    }

    fn from_keys(keys: Vec<TrustedKey>) -> Result<Self, BundleError> {
        if keys.is_empty() {
            return Err(BundleError::InvalidTrustStore(
                "trusted bundle keyring contains no keys".to_string(),
            ));
        }
        if keys.len() > MAX_TRUSTED_KEYS {
            return Err(BundleError::InvalidTrustStore(format!(
                "trusted bundle keyring has {} keys; limit is {MAX_TRUSTED_KEYS}",
                keys.len()
            )));
        }

        let mut validated = Vec::with_capacity(keys.len());
        for key in keys {
            validate_keyid(&key.keyid)?;
            if validated
                .iter()
                .any(|existing: &ValidatedKey| existing.meta.keyid == key.keyid)
            {
                return Err(BundleError::InvalidTrustStore(format!(
                    "duplicate trusted keyid '{}'",
                    key.keyid
                )));
            }

            let decoded = BASE64_STANDARD
                .decode(key.public_key.trim())
                .map_err(|error| {
                    BundleError::InvalidTrustStore(format!(
                        "public key for '{}' is not valid base64: {error}",
                        key.keyid
                    ))
                })?;
            let public_key: [u8; 32] = decoded.try_into().map_err(|bytes: Vec<u8>| {
                BundleError::InvalidTrustStore(format!(
                    "public key for '{}' must be 32 bytes, got {}",
                    key.keyid,
                    bytes.len()
                ))
            })?;

            let not_before = key
                .not_before
                .as_deref()
                .map(|value| parse_key_time(&key.keyid, "not_before", value))
                .transpose()?;
            let not_after = key
                .not_after
                .as_deref()
                .map(|value| parse_key_time(&key.keyid, "not_after", value))
                .transpose()?;
            if let (Some(start), Some(end)) = (not_before, not_after) {
                if start >= end {
                    return Err(BundleError::InvalidTrustStore(format!(
                        "key '{}' has not_before >= not_after",
                        key.keyid
                    )));
                }
            }

            validated.push(ValidatedKey {
                meta: key,
                public_key,
                not_before,
                not_after,
            });
        }

        Ok(Self { keys: validated })
    }

    /// Number of trusted keys in the store.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when the store has no keys (never true for a constructed store).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Key identifiers present in this store (including revoked keys).
    pub fn keyids(&self) -> Vec<&str> {
        self.keys
            .iter()
            .map(|key| key.meta.keyid.as_str())
            .collect()
    }

    /// Verify one detached DSSE signature against this trust store.
    ///
    /// On success returns the trusted `keyid` whose key verified the
    /// signature. A matching key that is revoked or outside its validity
    /// window is rejected even if the cryptographic signature is valid.
    pub fn verify_signature(
        &self,
        keyid: &str,
        signature_base64: &str,
        signed_bytes: &[u8],
        now: OffsetDateTime,
    ) -> Result<String, BundleError> {
        if keyid.is_empty() {
            return Err(BundleError::SignatureVerificationFailed(
                "signature is missing keyid".to_string(),
            ));
        }
        let Some(key) = self.keys.iter().find(|key| key.meta.keyid == keyid) else {
            return Err(BundleError::SignatureVerificationFailed(format!(
                "unknown keyid '{keyid}'"
            )));
        };

        if key.meta.revoked {
            return Err(BundleError::RevokedKey(keyid.to_string()));
        }
        let within_start = key.not_before.map(|start| now >= start).unwrap_or(true);
        let within_end = key.not_after.map(|end| now <= end).unwrap_or(true);
        if !within_start || !within_end {
            return Err(BundleError::KeyOutsideValidity {
                keyid: keyid.to_string(),
                not_before: key
                    .not_before
                    .map(crate::time_util::format_timestamp)
                    .unwrap_or_else(|| "unbounded".to_string()),
                not_after: key
                    .not_after
                    .map(crate::time_util::format_timestamp)
                    .unwrap_or_else(|| "unbounded".to_string()),
                now: crate::time_util::format_timestamp(now),
            });
        }

        let signature_bytes = BASE64_STANDARD
            .decode(signature_base64.trim())
            .map_err(|error| BundleError::InvalidBase64 {
                field: "signature",
                message: error.to_string(),
            })?;
        if signature_bytes.len() != 64 {
            return Err(BundleError::InvalidSignature {
                keyid: keyid.to_string(),
            });
        }

        UnparsedPublicKey::new(&signature::ED25519, &key.public_key)
            .verify(signed_bytes, &signature_bytes)
            .map_err(|_| BundleError::InvalidSignature {
                keyid: keyid.to_string(),
            })?;

        Ok(keyid.to_string())
    }
}

impl Default for TrustStore {
    fn default() -> Self {
        Self::builtin()
    }
}

fn validate_keyid(keyid: &str) -> Result<(), BundleError> {
    if keyid.is_empty() || keyid.len() > 128 {
        return Err(BundleError::InvalidTrustStore(format!(
            "keyid must be 1..=128 characters, got {}",
            keyid.len()
        )));
    }
    if !keyid
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(BundleError::InvalidTrustStore(format!(
            "keyid '{keyid}' contains unsupported characters"
        )));
    }
    Ok(())
}

fn parse_key_time(
    keyid: &str,
    field: &'static str,
    value: &str,
) -> Result<OffsetDateTime, BundleError> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|error| {
        BundleError::InvalidTrustStore(format!(
            "key '{keyid}' has invalid {field} timestamp '{value}': {error}"
        ))
    })
}
