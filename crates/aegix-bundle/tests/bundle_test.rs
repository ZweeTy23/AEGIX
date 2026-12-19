mod common;

use aegix_bundle::{
    pre_auth_encoding, sign_bundle, verify_bundle, verify_bundle_allowing_expired, BundleDocument,
    BundleError, BundleKind, BundleSignature, SignedBundle, TrustStore, MAX_CONTENT_BYTES,
    MAX_ENVELOPE_BYTES,
};
use base64::prelude::*;
use common::{ctx, document, fixed_now, signed, test_key, trust_from_key_values};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;

fn assert_error_contains(result: Result<impl std::fmt::Debug, BundleError>, needle: &str) {
    let error = result.expect_err("expected bundle verification failure");
    assert!(
        error.to_string().contains(needle),
        "expected error containing '{needle}', got: {error}"
    );
}

#[test]
fn signed_bundle_roundtrips_with_metadata_and_hashes() {
    let (pair, _) = test_key(7, "test-key");
    let doc = document(42, br#"{"advisories":[]}"#);
    let bytes = sign_bundle(&doc, "test-key", &pair).expect("sign");
    let trust = trust_from_key_values(vec![json!({
        "keyid": "test-key",
        "algorithm": "ed25519",
        "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
    })]);

    let verified = verify_bundle(&bytes, &trust, &ctx()).expect("verify");
    assert_eq!(verified.kind, BundleKind::Advisories);
    assert_eq!(verified.version, 42);
    assert_eq!(verified.keyid, "test-key");
    assert_eq!(verified.content, br#"{"advisories":[]}"#);
    assert_eq!(verified.content_sha256.len(), 64);
    assert_eq!(verified.payload_sha256.len(), 64);
    assert_eq!(verified.envelope_sha256.len(), 64);
    assert!(!verified.is_expired_at(fixed_now()));
    assert_eq!(verified.min_aegix_version, "1.1.0");
    assert_eq!(pre_auth_encoding("t", b"p"), b"DSSEv1 1 t 1 p".to_vec());
}

#[test]
fn builtin_trust_store_pins_the_production_root_key() {
    let trust = TrustStore::builtin();
    assert_eq!(trust.len(), 1);
    assert_eq!(trust.keyids(), vec![aegix_bundle::PINNED_ROOT_KEY_ID]);

    // A bundle signed by another key claiming the pinned keyid must fail.
    let doc = document(1, b"{}");
    let (pair, _) = test_key(9, aegix_bundle::PINNED_ROOT_KEY_ID);
    let bytes = sign_bundle(&doc, aegix_bundle::PINNED_ROOT_KEY_ID, &pair).expect("sign");
    let error = verify_bundle(&bytes, &trust, &ctx()).expect_err("must reject");
    assert!(
        matches!(
            error,
            BundleError::InvalidSignature { .. } | BundleError::SignatureVerificationFailed(_)
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn rejects_tampered_envelope_payload_and_signature() {
    let (pair, bytes) = signed(&document(1, b"content"), "test-key", 1);
    let trust = trust_from_key_values(vec![json!({
        "keyid": "test-key",
        "algorithm": "ed25519",
        "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
    })]);

    let mut envelope: SignedBundle = serde_json::from_slice(&bytes).expect("parse envelope");
    envelope.payload = BASE64_STANDARD.encode(br#"{"schema_version":1}"#);
    let tampered_payload = serde_json::to_vec(&envelope).expect("serialize");
    assert_error_contains(
        verify_bundle(&tampered_payload, &trust, &ctx()),
        "signature is invalid",
    );

    let mut envelope: SignedBundle = serde_json::from_slice(&bytes).expect("parse envelope");
    envelope.signatures[0].sig = BASE64_STANDARD.encode([0u8; 64]);
    let tampered_sig = serde_json::to_vec(&envelope).expect("serialize");
    assert_error_contains(
        verify_bundle(&tampered_sig, &trust, &ctx()),
        "signature is invalid",
    );
}

#[test]
fn rejects_content_hash_mismatch_even_when_signed() {
    let (pair, _) = test_key(3, "test-key");
    let mut doc = document(1, b"original");
    doc.content = BASE64_STANDARD.encode(b"swapped");
    let bytes = sign_bundle(&doc, "test-key", &pair).expect("sign");
    let trust = trust_from_key_values(vec![json!({
        "keyid": "test-key",
        "algorithm": "ed25519",
        "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
    })]);
    assert_error_contains(
        verify_bundle(&bytes, &trust, &ctx()),
        "content SHA-256 mismatch",
    );
}

#[test]
fn rejects_wrong_payload_type_schema_and_unknown_document_fields() {
    let (pair, bytes) = signed(&document(1, b"content"), "test-key", 2);
    let trust = trust_from_key_values(vec![json!({
        "keyid": "test-key",
        "algorithm": "ed25519",
        "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
    })]);

    let mut envelope: SignedBundle = serde_json::from_slice(&bytes).expect("parse envelope");
    envelope.payload_type = "application/json".to_string();
    let wrong_type = serde_json::to_vec(&envelope).expect("serialize");
    assert!(matches!(
        verify_bundle(&wrong_type, &trust, &ctx()),
        Err(BundleError::UnsupportedPayloadType(_))
    ));

    let mut doc = document(1, b"content");
    doc.schema_version = 2;
    let bytes = sign_bundle(&doc, "test-key", &pair).expect("sign");
    assert!(matches!(
        verify_bundle(&bytes, &trust, &ctx()),
        Err(BundleError::UnsupportedSchemaVersion(2))
    ));

    let mut doc = document(1, b"content");
    doc.version = 0;
    let bytes = sign_bundle(&doc, "test-key", &pair).expect("sign");
    assert_error_contains(
        verify_bundle(&bytes, &trust, &ctx()),
        "version must be >= 1",
    );

    let mut value = serde_json::to_value(document(1, b"content")).expect("doc json");
    value["unexpected"] = json!(true);
    assert!(serde_json::from_value::<BundleDocument>(value).is_err());
}

#[test]
fn rejects_expired_and_future_bundles() {
    let (pair, _) = test_key(4, "test-key");
    let trust = trust_from_key_values(vec![json!({
        "keyid": "test-key",
        "algorithm": "ed25519",
        "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
    })]);

    let expired_doc = BundleDocument::new(
        BundleKind::Advisories,
        1,
        "2026-12-15T00:00:00Z",
        "2026-12-16T11:00:00Z",
        "1.1.0",
        b"content",
    )
    .expect("doc");
    let expired_bytes = sign_bundle(&expired_doc, "test-key", &pair).expect("sign");
    assert!(matches!(
        verify_bundle(&expired_bytes, &trust, &ctx()),
        Err(BundleError::Expired { .. })
    ));
    let allowed = verify_bundle_allowing_expired(&expired_bytes, &trust, &ctx())
        .expect("last-known-good verification");
    assert!(allowed.is_expired_at(fixed_now()));

    let future_doc = BundleDocument::new(
        BundleKind::Advisories,
        2,
        "2026-12-16T12:10:00Z",
        "2027-01-01T00:00:00Z",
        "1.1.0",
        b"content",
    )
    .expect("doc");
    let future_bytes = sign_bundle(&future_doc, "test-key", &pair).expect("sign");
    assert!(matches!(
        verify_bundle(&future_bytes, &trust, &ctx()),
        Err(BundleError::NotYetValid { .. })
    ));

    // Small clock skew is tolerated.
    let skew_doc = BundleDocument::new(
        BundleKind::Advisories,
        3,
        "2026-12-16T12:01:00Z",
        "2027-01-01T00:00:00Z",
        "1.1.0",
        b"content",
    )
    .expect("doc");
    let skew_bytes = sign_bundle(&skew_doc, "test-key", &pair).expect("sign");
    assert!(verify_bundle(&skew_bytes, &trust, &ctx()).is_ok());

    let invalid_lifetime = BundleDocument::new(
        BundleKind::Advisories,
        4,
        "2026-12-16T00:00:00Z",
        "2026-12-16T00:00:00Z",
        "1.1.0",
        b"content",
    )
    .expect("doc");
    let bytes = sign_bundle(&invalid_lifetime, "test-key", &pair).expect("sign");
    assert!(matches!(
        verify_bundle(&bytes, &trust, &ctx()),
        Err(BundleError::InvalidLifetime { .. })
    ));
}

#[test]
fn rejects_old_binary_and_invalid_semver() {
    let (pair, _) = test_key(5, "test-key");
    let trust = trust_from_key_values(vec![json!({
        "keyid": "test-key",
        "algorithm": "ed25519",
        "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
    })]);

    let doc = BundleDocument::new(
        BundleKind::Advisories,
        1,
        "2026-12-16T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "1.2.0",
        b"content",
    )
    .expect("doc");
    let bytes = sign_bundle(&doc, "test-key", &pair).expect("sign");
    assert!(matches!(
        verify_bundle(&bytes, &trust, &ctx()),
        Err(BundleError::BinaryTooOld { .. })
    ));

    let mut doc = document(2, b"content");
    doc.min_aegix_version = "not-a-version".to_string();
    let bytes = sign_bundle(&doc, "test-key", &pair).expect("sign");
    assert_error_contains(verify_bundle(&bytes, &trust, &ctx()), "min_aegix_version");
}

#[test]
fn rejects_missing_and_excessive_signatures_and_invalid_base64() {
    let (pair, bytes) = signed(&document(1, b"content"), "test-key", 6);
    let trust = trust_from_key_values(vec![json!({
        "keyid": "test-key",
        "algorithm": "ed25519",
        "public_key": BASE64_STANDARD.encode(pair.public_key().as_ref())
    })]);

    let mut envelope: SignedBundle = serde_json::from_slice(&bytes).expect("parse");
    envelope.signatures.clear();
    let missing = serde_json::to_vec(&envelope).expect("serialize");
    assert!(matches!(
        verify_bundle(&missing, &trust, &ctx()),
        Err(BundleError::NoSignatures)
    ));

    let mut envelope: SignedBundle = serde_json::from_slice(&bytes).expect("parse");
    envelope.signatures = vec![
        BundleSignature {
            keyid: "test-key".to_string(),
            sig: BASE64_STANDARD.encode([0u8; 64]),
        };
        9
    ];
    let too_many = serde_json::to_vec(&envelope).expect("serialize");
    assert!(matches!(
        verify_bundle(&too_many, &trust, &ctx()),
        Err(BundleError::TooManySignatures { .. })
    ));

    let mut envelope: SignedBundle = serde_json::from_slice(&bytes).expect("parse");
    envelope.payload = "not-base64***".to_string();
    let bad_b64 = serde_json::to_vec(&envelope).expect("serialize");
    assert!(matches!(
        verify_bundle(&bad_b64, &trust, &ctx()),
        Err(BundleError::InvalidBase64 { .. })
    ));
}

#[test]
fn trust_store_supports_rotation_and_revokes_or_expires_keys() {
    let (key_a, material_a) = test_key(11, "root-a");
    let (key_b, material_b) = test_key(12, "root-b");
    let doc = document(1, b"content");
    let signed_a = sign_bundle(&doc, "root-a", &key_a).expect("sign a");
    let signed_b = sign_bundle(&doc, "root-b", &key_b).expect("sign b");

    // Both keys overlap during rotation.
    let rotated = trust_from_key_values(vec![material_a.clone(), material_b.clone()]);
    assert_eq!(
        verify_bundle(&signed_a, &rotated, &ctx())
            .expect("verify old key")
            .keyid,
        "root-a"
    );
    assert_eq!(
        verify_bundle(&signed_b, &rotated, &ctx())
            .expect("verify new key")
            .keyid,
        "root-b"
    );

    let mut revoked_a = material_a.clone();
    revoked_a["revoked"] = json!(true);
    let trust = trust_from_key_values(vec![revoked_a, material_b.clone()]);
    assert!(matches!(
        verify_bundle(&signed_a, &trust, &ctx()),
        Err(BundleError::RevokedKey(_))
    ));
    assert!(verify_bundle(&signed_b, &trust, &ctx()).is_ok());

    let mut future_a = material_a.clone();
    future_a["not_before"] = json!("2027-01-01T00:00:00Z");
    let trust = trust_from_key_values(vec![future_a, material_b.clone()]);
    assert!(matches!(
        verify_bundle(&signed_a, &trust, &ctx()),
        Err(BundleError::KeyOutsideValidity { .. })
    ));

    let mut expired_a = material_a;
    expired_a["not_after"] = json!("2025-01-01T00:00:00Z");
    let trust = trust_from_key_values(vec![expired_a, material_b]);
    assert!(matches!(
        verify_bundle(&signed_a, &trust, &ctx()),
        Err(BundleError::KeyOutsideValidity { .. })
    ));
}

#[test]
fn trust_store_rejects_malformed_keyrings() {
    let (_, material) = test_key(13, "root-a");
    let public_key = material["public_key"].as_str().unwrap().to_string();

    let cases = vec![
        json!({"schema_version": 1, "keys": []}),
        json!({"schema_version": 2, "keys": [material.clone()]}),
        json!({"schema_version": 1, "keys": [material.clone()], "extra": true}),
        json!({"schema_version": 1, "keys": [{"keyid": "bad key!", "algorithm": "ed25519", "public_key": public_key}]}),
        json!({"schema_version": 1, "keys": [{"keyid": "root-a", "algorithm": "ed25519", "public_key": "not-base64***"}]}),
        json!({"schema_version": 1, "keys": [{"keyid": "root-a", "algorithm": "ed25519", "public_key": "AAAA"}]}),
        json!({"schema_version": 1, "keys": [material.clone(), material]}),
    ];
    for case in cases {
        let result = TrustStore::from_json_str(&serde_json::to_string(&case).unwrap());
        assert!(result.is_err(), "must reject keyring {case}");
    }
}

#[test]
fn enforces_bounded_document_and_envelope_sizes() {
    let huge_content = vec![0u8; MAX_CONTENT_BYTES + 1];
    let error = BundleDocument::new(
        BundleKind::Advisories,
        1,
        "2026-12-16T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "1.1.0",
        &huge_content,
    )
    .expect_err("oversize content must fail");
    assert!(matches!(error, BundleError::TooLarge { .. }));

    let huge_envelope = vec![b' '; MAX_ENVELOPE_BYTES as usize + 1];
    let trust = TrustStore::builtin();
    let error = verify_bundle(&huge_envelope, &trust, &ctx()).expect_err("oversize envelope");
    assert!(matches!(error, BundleError::TooLarge { .. }));
}

#[test]
fn envelope_signature_keyid_is_required() {
    let doc = document(1, b"content");
    let pair = Ed25519KeyPair::from_seed_unchecked(&[14u8; 32]).expect("key");
    let payload_bytes = serde_json::to_vec(&doc).expect("payload");
    let pae = pre_auth_encoding(aegix_bundle::PAYLOAD_TYPE, &payload_bytes);
    let envelope = SignedBundle {
        payload_type: aegix_bundle::PAYLOAD_TYPE.to_string(),
        payload: BASE64_STANDARD.encode(&payload_bytes),
        signatures: vec![BundleSignature {
            keyid: String::new(),
            sig: BASE64_STANDARD.encode(pair.sign(&pae).as_ref()),
        }],
    };
    let encoded = serde_json::to_vec(&envelope).expect("encode");
    let trust = TrustStore::builtin();
    assert!(verify_bundle(&encoded, &trust, &ctx()).is_err());
}
