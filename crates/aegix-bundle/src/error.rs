//! Typed errors for signed content bundle verification, trust, and storage.

#![deny(unsafe_code)]

use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("I/O error at '{}': {source}", path.display())]
    IoAt {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid bundle document: {0}")]
    InvalidDocument(String),

    #[error("{what} exceeds the {limit} byte limit (got {actual})")]
    TooLarge {
        what: &'static str,
        actual: u64,
        limit: u64,
    },

    #[error("invalid base64 in {field}: {message}")]
    InvalidBase64 {
        field: &'static str,
        message: String,
    },

    #[error("unsupported bundle schema version {0}")]
    UnsupportedSchemaVersion(u32),

    #[error("unsupported DSSE payload type '{0}'")]
    UnsupportedPayloadType(String),

    #[error("bundle contains no signatures")]
    NoSignatures,

    #[error("bundle contains more than {limit} signatures")]
    TooManySignatures { limit: usize },

    #[error("bundle signature is invalid for key '{keyid}'")]
    InvalidSignature { keyid: String },

    #[error("no trusted bundle key verified the signature: {0}")]
    SignatureVerificationFailed(String),

    #[error("invalid bundle trust store: {0}")]
    InvalidTrustStore(String),

    #[error("trusted bundle key '{0}' is revoked")]
    RevokedKey(String),

    #[error(
        "trusted bundle key '{keyid}' is not valid at {now} (valid {not_before}..{not_after})"
    )]
    KeyOutsideValidity {
        keyid: String,
        not_before: String,
        not_after: String,
        now: String,
    },

    #[error("invalid timestamp in field '{field}': '{value}': {reason}")]
    InvalidTimestamp {
        field: &'static str,
        value: String,
        reason: String,
    },

    #[error("bundle created_at '{created_at}' is in the future (verification time {now})")]
    NotYetValid { created_at: String, now: String },

    #[error("bundle expired at '{expires_at}' (verification time {now})")]
    Expired { expires_at: String, now: String },

    #[error("bundle expires_at '{expires_at}' is not after created_at '{created_at}'")]
    InvalidLifetime {
        created_at: String,
        expires_at: String,
    },

    #[error("bundle content SHA-256 mismatch: expected {expected}, calculated {actual}")]
    ContentHashMismatch { expected: String, actual: String },

    #[error("bundle requires Aegix >= {required}, current version is {current}")]
    BinaryTooOld { required: String, current: String },

    #[error(
        "bundle version {incoming} for '{kind}' is not newer than installed version {installed}"
    )]
    RollbackRejected {
        kind: String,
        incoming: u64,
        installed: u64,
    },

    #[error("invalid bundle store state: {0}")]
    InvalidState(String),

    #[error("stored bundle record for '{kind}' is inconsistent: {detail}")]
    RecordMismatch { kind: String, detail: String },
}
