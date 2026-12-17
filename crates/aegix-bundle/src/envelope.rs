//! Signed, versioned content bundle envelope and strict verification.
//!
//! Wire format: a DSSE-style envelope (`payloadType`, `payload`,
//! `signatures`) whose base64 payload is a strict `BundleDocument`. The
//! document carries the bundle metadata, content hash, and base64 content
//! bytes. Issuer-specific content schemas are validated by the consuming
//! engine after signature, metadata, and hash verification succeed.

#![deny(unsafe_code)]

use crate::error::BundleError;
use crate::time_util::{format_timestamp, parse_timestamp};
use crate::trust::TrustStore;
use base64::prelude::*;
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use time::{Duration, OffsetDateTime};

/// DSSE payload type for Aegix content bundles.
pub const PAYLOAD_TYPE: &str = "application/vnd.aegix.content-bundle+json";

/// Only bundle schema version understood by this release.
pub const BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted raw signed envelope size (24 MiB).
pub const MAX_ENVELOPE_BYTES: u64 = 24 * 1024 * 1024;

/// Maximum decoded signed payload size (16 MiB).
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum decoded content payload size (12 MiB).
pub const MAX_CONTENT_BYTES: usize = 12 * 1024 * 1024;

/// Maximum number of signatures checked in one envelope.
pub const MAX_SIGNATURES: usize = 8;

/// Maximum tolerated clock skew for a bundle `created_at` timestamp.
pub const MAX_FUTURE_CREATED_SKEW_SECS: i64 = 300;

/// Content category shipped inside a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BundleKind {
    Advisories,
    SastRules,
    SecretRules,
    IacPolicies,
}

impl BundleKind {
    /// Stable lowercase file/state key for this bundle kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Advisories => "advisories",
            Self::SastRules => "sast-rules",
            Self::SecretRules => "secret-rules",
            Self::IacPolicies => "iac-policies",
        }
    }
}

impl fmt::Display for BundleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// DSSE-style detached signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSignature {
    pub keyid: String,
    pub sig: String,
}

/// Signed envelope as stored on disk or fetched from a mirror.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBundle {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<BundleSignature>,
}

/// Strict signed document inside the DSSE payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleDocument {
    pub schema_version: u32,
    pub kind: BundleKind,
    /// Monotonic per-kind release sequence; must increase on every update.
    pub version: u64,
    /// RFC 3339 UTC creation timestamp.
    pub created_at: String,
    /// RFC 3339 UTC expiry timestamp; expired bundles are rejected on install.
    pub expires_at: String,
    /// Minimum Aegix semver required to consume this bundle.
    pub min_aegix_version: String,
    /// Lowercase hex SHA-256 of the decoded content bytes.
    pub content_sha256: String,
    /// Standard base64 of the kind-specific content bytes.
    pub content: String,
}

impl BundleDocument {
    /// Build a bundle document, hashing and base64-encoding `content`.
    pub fn new(
        kind: BundleKind,
        version: u64,
        created_at: impl Into<String>,
        expires_at: impl Into<String>,
        min_aegix_version: impl Into<String>,
        content: &[u8],
    ) -> Result<Self, BundleError> {
        if content.len() > MAX_CONTENT_BYTES {
            return Err(BundleError::TooLarge {
                what: "bundle content",
                actual: content.len() as u64,
                limit: MAX_CONTENT_BYTES as u64,
            });
        }
        Ok(Self {
            schema_version: BUNDLE_SCHEMA_VERSION,
            kind,
            version,
            created_at: created_at.into(),
            expires_at: expires_at.into(),
            min_aegix_version: min_aegix_version.into(),
            content_sha256: sha256_hex(content),
            content: BASE64_STANDARD.encode(content),
        })
    }
}

/// Verification inputs that are not part of the signed document.
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    pub now: OffsetDateTime,
    pub aegix_version: &'a str,
}

impl<'a> VerifyContext<'a> {
    pub fn new(now: OffsetDateTime, aegix_version: &'a str) -> Self {
        Self { now, aegix_version }
    }

    pub fn current(aegix_version: &'a str) -> Self {
        Self {
            now: OffsetDateTime::now_utc(),
            aegix_version,
        }
    }
}

/// Fully verified bundle, ready for content-schema validation and use.
#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub kind: BundleKind,
    pub version: u64,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub min_aegix_version: String,
    pub content_sha256: String,
    pub payload_sha256: String,
    pub envelope_sha256: String,
    pub content: Vec<u8>,
    pub keyid: String,
}

impl VerifiedBundle {
    /// True when the bundle expiry has passed at `now`.
    pub fn is_expired_at(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }

    /// Creation timestamp formatted as RFC 3339 UTC.
    pub fn created_at_rfc3339(&self) -> String {
        format_timestamp(self.created_at)
    }

    /// Expiry timestamp formatted as RFC 3339 UTC.
    pub fn expires_at_rfc3339(&self) -> String {
        format_timestamp(self.expires_at)
    }
}

/// Sign a bundle document with an Ed25519 keypair, producing envelope JSON.
///
/// This helper exists for CI-side content publishing and tests. The shipping
/// CLI never exposes bundle signing, and the production private key is not
/// embedded in the binary or repository.
pub fn sign_bundle(
    document: &BundleDocument,
    keyid: &str,
    keypair: &Ed25519KeyPair,
) -> Result<Vec<u8>, BundleError> {
    if keyid.is_empty() || keyid.len() > 128 {
        return Err(BundleError::InvalidDocument(
            "signing keyid must be 1..=128 characters".to_string(),
        ));
    }

    let payload_bytes = serde_json::to_vec(document)?;
    if payload_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(BundleError::TooLarge {
            what: "bundle payload",
            actual: payload_bytes.len() as u64,
            limit: MAX_PAYLOAD_BYTES as u64,
        });
    }

    let payload = BASE64_STANDARD.encode(&payload_bytes);
    let pae = pre_auth_encoding(PAYLOAD_TYPE, &payload_bytes);
    let signature = BASE64_STANDARD.encode(keypair.sign(&pae).as_ref());

    let envelope = SignedBundle {
        payload_type: PAYLOAD_TYPE.to_string(),
        payload,
        signatures: vec![BundleSignature {
            keyid: keyid.to_string(),
            sig: signature,
        }],
    };
    let bytes = serde_json::to_vec_pretty(&envelope)?;
    if bytes.len() as u64 > MAX_ENVELOPE_BYTES {
        return Err(BundleError::TooLarge {
            what: "bundle envelope",
            actual: bytes.len() as u64,
            limit: MAX_ENVELOPE_BYTES,
        });
    }
    Ok(bytes)
}

/// Verify a signed bundle strictly (including expiry).
pub fn verify_bundle(
    envelope_bytes: &[u8],
    trust: &TrustStore,
    ctx: &VerifyContext<'_>,
) -> Result<VerifiedBundle, BundleError> {
    verify_bundle_inner(envelope_bytes, trust, ctx, false)
}

/// Verify a signed bundle allowing an expired timestamp.
///
/// Used only to keep a previously installed last-known-good advisory database
/// usable for scanning while warning the operator to run `aegix db update`.
/// New installs and `db verify` must use [`verify_bundle`].
pub fn verify_bundle_allowing_expired(
    envelope_bytes: &[u8],
    trust: &TrustStore,
    ctx: &VerifyContext<'_>,
) -> Result<VerifiedBundle, BundleError> {
    verify_bundle_inner(envelope_bytes, trust, ctx, true)
}

fn verify_bundle_inner(
    envelope_bytes: &[u8],
    trust: &TrustStore,
    ctx: &VerifyContext<'_>,
    allow_expired: bool,
) -> Result<VerifiedBundle, BundleError> {
    if envelope_bytes.len() as u64 > MAX_ENVELOPE_BYTES {
        return Err(BundleError::TooLarge {
            what: "bundle envelope",
            actual: envelope_bytes.len() as u64,
            limit: MAX_ENVELOPE_BYTES,
        });
    }

    let envelope: SignedBundle = serde_json::from_slice(envelope_bytes)?;
    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(BundleError::UnsupportedPayloadType(envelope.payload_type));
    }
    if envelope.signatures.is_empty() {
        return Err(BundleError::NoSignatures);
    }
    if envelope.signatures.len() > MAX_SIGNATURES {
        return Err(BundleError::TooManySignatures {
            limit: MAX_SIGNATURES,
        });
    }

    let payload_bytes = decode_base64_bounded("payload", &envelope.payload, MAX_PAYLOAD_BYTES)?;
    let pae = pre_auth_encoding(&envelope.payload_type, &payload_bytes);

    let mut verified_keyid = None;
    let mut primary_error = None;
    let mut errors = Vec::new();
    for signature in &envelope.signatures {
        match trust.verify_signature(&signature.keyid, &signature.sig, &pae, ctx.now) {
            Ok(keyid) => {
                verified_keyid = Some(keyid);
                break;
            }
            Err(error) => {
                errors.push(error.to_string());
                if primary_error.is_none() {
                    primary_error = Some(error);
                }
            }
        }
    }
    let Some(keyid) = verified_keyid else {
        return Err(primary_error.unwrap_or_else(|| {
            BundleError::SignatureVerificationFailed(if errors.is_empty() {
                "no signatures checked".to_string()
            } else {
                errors.join("; ")
            })
        }));
    };

    // Only parse the signed document after a trusted signature has verified
    // the exact payload bytes.
    let document: BundleDocument = serde_json::from_slice(&payload_bytes)?;
    if document.schema_version != BUNDLE_SCHEMA_VERSION {
        return Err(BundleError::UnsupportedSchemaVersion(
            document.schema_version,
        ));
    }
    if document.version == 0 {
        return Err(BundleError::InvalidDocument(
            "bundle version must be >= 1".to_string(),
        ));
    }

    let created_at = parse_timestamp("created_at", &document.created_at)?;
    let expires_at = parse_timestamp("expires_at", &document.expires_at)?;
    if expires_at <= created_at {
        return Err(BundleError::InvalidLifetime {
            created_at: document.created_at,
            expires_at: document.expires_at,
        });
    }
    if created_at > ctx.now + Duration::seconds(MAX_FUTURE_CREATED_SKEW_SECS) {
        return Err(BundleError::NotYetValid {
            created_at: format_timestamp(created_at),
            now: format_timestamp(ctx.now),
        });
    }
    if !allow_expired && ctx.now >= expires_at {
        return Err(BundleError::Expired {
            expires_at: format_timestamp(expires_at),
            now: format_timestamp(ctx.now),
        });
    }

    let required = semver::Version::parse(&document.min_aegix_version).map_err(|error| {
        BundleError::InvalidDocument(format!(
            "invalid min_aegix_version '{}': {error}",
            document.min_aegix_version
        ))
    })?;
    let current = semver::Version::parse(ctx.aegix_version).map_err(|error| {
        BundleError::InvalidDocument(format!(
            "invalid verifier Aegix version '{}': {error}",
            ctx.aegix_version
        ))
    })?;
    if current < required {
        return Err(BundleError::BinaryTooOld {
            required: document.min_aegix_version,
            current: ctx.aegix_version.to_string(),
        });
    }

    let content = decode_base64_bounded("content", &document.content, MAX_CONTENT_BYTES)?;
    let actual_hash = sha256_hex(&content);
    if document.content_sha256.to_ascii_lowercase() != actual_hash {
        return Err(BundleError::ContentHashMismatch {
            expected: document.content_sha256,
            actual: actual_hash,
        });
    }

    Ok(VerifiedBundle {
        kind: document.kind,
        version: document.version,
        created_at,
        expires_at,
        min_aegix_version: document.min_aegix_version,
        content_sha256: actual_hash,
        payload_sha256: sha256_hex(&payload_bytes),
        envelope_sha256: sha256_hex(envelope_bytes),
        content,
        keyid,
    })
}

fn decode_base64_bounded(
    field: &'static str,
    encoded: &str,
    max_decoded: usize,
) -> Result<Vec<u8>, BundleError> {
    let max_encoded = max_decoded
        .checked_add(2)
        .and_then(|value| value.checked_div(3))
        .and_then(|value| value.checked_mul(4))
        .unwrap_or(usize::MAX);
    if encoded.len() > max_encoded {
        return Err(BundleError::TooLarge {
            what: field,
            actual: encoded.len() as u64,
            limit: max_encoded as u64,
        });
    }
    let decoded = BASE64_STANDARD
        .decode(encoded)
        .map_err(|error| BundleError::InvalidBase64 {
            field,
            message: error.to_string(),
        })?;
    if decoded.len() > max_decoded {
        return Err(BundleError::TooLarge {
            what: field,
            actual: decoded.len() as u64,
            limit: max_decoded as u64,
        });
    }
    Ok(decoded)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    aegix_core::hex_lower(digest.as_slice())
}

/// DSSE v1 pre-authentication encoding. This implementation is independent
/// of the pipeline/SLSA keyring and must match the DSSE specification.
pub fn pre_auth_encoding(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut pae = Vec::with_capacity(payload_type.len() + payload.len() + 32);
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(payload_type.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload_type.as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload);
    pae
}
