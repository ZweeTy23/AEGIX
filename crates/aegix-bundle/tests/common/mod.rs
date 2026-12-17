#![allow(dead_code)]

use aegix_bundle::{
    sign_bundle, verify_bundle, BundleDocument, BundleKind, TrustStore, VerifyContext,
};
use base64::prelude::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub fn test_key(seed: u8, keyid: &str) -> (Ed25519KeyPair, Value) {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("deterministic key");
    let public_key = BASE64_STANDARD.encode(pair.public_key().as_ref());
    (
        pair,
        json!({
            "keyid": keyid,
            "algorithm": "ed25519",
            "public_key": public_key
        }),
    )
}

pub fn trust_from_key_values(keys: Vec<Value>) -> TrustStore {
    let json = json!({
        "schema_version": 1,
        "keys": keys
    });
    TrustStore::from_json_str(&serde_json::to_string(&json).unwrap()).expect("valid trust store")
}

pub fn fixed_now() -> OffsetDateTime {
    OffsetDateTime::parse("2026-12-16T12:00:00Z", &Rfc3339).expect("fixed timestamp")
}

pub fn ctx() -> VerifyContext<'static> {
    VerifyContext::new(fixed_now(), "1.1.0")
}

pub fn document(version: u64, content: &[u8]) -> BundleDocument {
    BundleDocument::new(
        BundleKind::Advisories,
        version,
        "2026-12-16T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "1.1.0",
        content,
    )
    .expect("valid bundle document")
}

pub fn signed(document: &BundleDocument, keyid: &str, seed: u8) -> (Ed25519KeyPair, Vec<u8>) {
    let (pair, _) = test_key(seed, keyid);
    let bytes = sign_bundle(document, keyid, &pair).expect("sign bundle");
    (pair, bytes)
}

pub fn verified(
    version: u64,
    content: &[u8],
    keyid: &str,
    seed: u8,
) -> (Vec<u8>, aegix_bundle::VerifiedBundle) {
    let (pair, _) = test_key(seed, keyid);
    let doc = document(version, content);
    let bytes = sign_bundle(&doc, keyid, &pair).expect("sign bundle");
    let verified = verify_bundle(
        &bytes,
        &trust_from_key_values(vec![json!({
            "keyid": keyid,
            "algorithm": "ed25519",
            "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
        })]),
        &ctx(),
    )
    .expect("verify bundle");
    (bytes, verified)
}
