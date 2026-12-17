//! # Aegix Bundle (`aegix-bundle`)
//!
//! Signed, versioned, anti-rollback content bundles for shipping advisory and
//! rule data without a binary release. Envelope, key trust, expiry, minimum
//! binary compatibility, and atomic last-known-good storage are shared; each
//! consuming engine validates its own strict data-only content schema.

#![deny(unsafe_code)]

pub mod envelope;
pub mod error;
pub mod store;
mod time_util;
pub mod trust;

pub use envelope::{
    pre_auth_encoding, sign_bundle, verify_bundle, verify_bundle_allowing_expired, BundleDocument,
    BundleKind, BundleSignature, SignedBundle, VerifiedBundle, VerifyContext,
    BUNDLE_SCHEMA_VERSION, MAX_CONTENT_BYTES, MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES,
    MAX_SIGNATURES, PAYLOAD_TYPE,
};
pub use error::BundleError;
pub use store::{
    BundleStore, InstallOutcome, LoadedBundle, StoreState, StoredBundleRecord, MAX_STATE_BYTES,
    STORE_SCHEMA_VERSION,
};
pub use trust::{
    KeyAlgorithm, TrustStore, TrustedKey, MAX_KEYRING_BYTES, MAX_TRUSTED_KEYS, PINNED_ROOT_KEY_ID,
};
