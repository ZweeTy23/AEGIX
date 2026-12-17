mod common;

use aegix_bundle::{
    sign_bundle, verify_bundle_allowing_expired, BundleDocument, BundleError, BundleKind,
    BundleStore, TrustStore, VerifyContext,
};
use common::{ctx, fixed_now, test_key, trust_from_key_values, verified};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

fn trust_for(keyid: &str, seed: u8) -> TrustStore {
    let (_, material) = test_key(seed, keyid);
    trust_from_key_values(vec![material])
}

fn temp_store(name: &str) -> (std::path::PathBuf, BundleStore) {
    let root =
        std::env::temp_dir().join(format!("aegix-bundle-store-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    (root.clone(), BundleStore::new(root))
}

#[test]
fn installs_updates_and_refuses_rollback() {
    let (root, store) = temp_store("rollback");
    let trust = trust_for("test-key", 1);

    let (bytes_v1, verified_v1) = verified(1, b"one", "test-key", 1);
    let outcome = store
        .install(&verified_v1, &bytes_v1, fixed_now())
        .expect("install v1");
    assert_eq!(outcome.previous_version, None);
    assert_eq!(outcome.record.version, 1);
    assert_eq!(outcome.record.bundle_file, "advisories-v1.dsse.json");

    let (bytes_v2, verified_v2) = verified(2, b"two", "test-key", 1);
    let outcome = store
        .install(&verified_v2, &bytes_v2, fixed_now())
        .expect("install v2");
    assert_eq!(outcome.previous_version, Some(1));
    assert_eq!(
        outcome.record.previous_bundle_file.as_deref(),
        Some("advisories-v1.dsse.json")
    );

    // Downgrade and same-version replay are rejected and leave v2 active.
    let (bytes_v1_replay, verified_v1_replay) = verified(1, b"one-replay", "test-key", 1);
    let error = store
        .install(&verified_v1_replay, &bytes_v1_replay, fixed_now())
        .expect_err("rollback must fail");
    assert!(matches!(
        error,
        BundleError::RollbackRejected {
            incoming: 1,
            installed: 2,
            ..
        }
    ));
    let error = store
        .install(&verified_v2, &bytes_v2, fixed_now())
        .expect_err("same-version replay must fail");
    assert!(matches!(error, BundleError::RollbackRejected { .. }));

    let loaded = store
        .load_active_verified(BundleKind::Advisories, &trust, &ctx(), false)
        .expect("load active")
        .expect("installed bundle");
    assert_eq!(loaded.record.version, 2);
    assert_eq!(loaded.verified.content, b"two");
    assert!(!loaded.expired);
    assert!(store
        .bundles_dir()
        .join("advisories-v1.dsse.json")
        .is_file());
    assert!(store
        .bundles_dir()
        .join("advisories-v2.dsse.json")
        .is_file());

    let (_, verified_v3) = verified(3, b"three", "test-key", 1);
    let upgrade = store.check_upgrade(&verified_v3).expect("check upgrade");
    assert_eq!(upgrade.map(|record| record.version), Some(2));

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn keeps_last_known_good_and_prunes_older_bundles() {
    let (root, store) = temp_store("prune");
    for version in 1..=3u64 {
        let (bytes, verified) = verified(version, format!("v{version}").as_bytes(), "test-key", 2);
        store
            .install(&verified, &bytes, fixed_now())
            .expect("install");
    }
    assert!(store
        .bundles_dir()
        .join("advisories-v2.dsse.json")
        .is_file());
    assert!(store
        .bundles_dir()
        .join("advisories-v3.dsse.json")
        .is_file());
    assert!(!store.bundles_dir().join("advisories-v1.dsse.json").exists());
    let state = store.read_state().expect("state");
    let record = state.bundles.get("advisories").expect("record");
    assert_eq!(record.version, 3);
    assert_eq!(record.previous_version, Some(2));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn refuses_expired_install_and_allows_expired_last_known_good_for_reading() {
    let (root, store) = temp_store("expiry");
    let (pair, _) = test_key(3, "test-key");
    let trust = trust_for("test-key", 3);
    let expired_doc = BundleDocument::new(
        BundleKind::Advisories,
        1,
        "2026-12-15T00:00:00Z",
        "2026-12-16T11:00:00Z",
        "1.1.0",
        b"expired",
    )
    .expect("doc");
    let expired_bytes = sign_bundle(&expired_doc, "test-key", &pair).expect("sign");
    let expired_verified = verify_bundle_allowing_expired(&expired_bytes, &trust, &ctx())
        .expect("allow-expired verification");
    let error = store
        .install(&expired_verified, &expired_bytes, fixed_now())
        .expect_err("expired install must fail");
    assert!(matches!(error, BundleError::Expired { .. }));

    let (bytes, verified) = verified(1, b"fresh", "test-key", 3);
    store
        .install(&verified, &bytes, fixed_now())
        .expect("install fresh");
    let late_now = OffsetDateTime::parse("2027-01-02T00:00:00Z", &Rfc3339).expect("late now");
    let late_ctx = VerifyContext::new(late_now, "1.1.0");
    let strict = store.load_active_verified(BundleKind::Advisories, &trust, &late_ctx, false);
    assert!(matches!(strict, Err(BundleError::Expired { .. })));
    let loaded = store
        .load_active_verified(BundleKind::Advisories, &trust, &late_ctx, true)
        .expect("allow expired load")
        .expect("bundle");
    assert!(loaded.expired);
    assert_eq!(loaded.verified.content, b"fresh");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn detects_tampered_stored_envelope_and_mismatched_install_bytes() {
    let (root, store) = temp_store("tamper");
    let trust = trust_for("test-key", 4);
    let (bytes, verified) = verified(1, b"good", "test-key", 4);
    let error = store
        .install(&verified, b"not-the-signed-envelope", fixed_now())
        .expect_err("mismatched raw envelope");
    assert!(matches!(error, BundleError::RecordMismatch { .. }));
    assert!(
        !root.exists(),
        "failed pre-install check must not create store"
    );

    store
        .install(&verified, &bytes, fixed_now())
        .expect("install");
    let active = store.bundles_dir().join("advisories-v1.dsse.json");
    std::fs::write(&active, b"tampered-on-disk").expect("tamper");
    let error = store
        .active_envelope(BundleKind::Advisories)
        .expect_err("hash mismatch must be detected");
    assert!(matches!(error, BundleError::RecordMismatch { .. }));
    assert!(store
        .load_active_verified(BundleKind::Advisories, &trust, &ctx(), false)
        .is_err());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn rejects_corrupt_state_and_does_not_follow_state_symlink() {
    let (root, store) = temp_store("state");
    std::fs::create_dir_all(&root).expect("create root");
    std::fs::write(root.join("state.json"), b"{not-json").expect("write corrupt");
    let error = store.read_state().expect_err("corrupt state");
    assert!(matches!(error, BundleError::InvalidState(_)));

    let state = std::fs::read_to_string(root.join("state.json")).unwrap_or_default();
    assert_eq!(state, "{not-json");
    let _ = std::fs::remove_dir_all(&root);

    #[cfg(unix)]
    {
        let (root, store) = temp_store("state-symlink");
        std::fs::create_dir_all(&root).expect("create root");
        let victim = root.join("victim.json");
        std::fs::write(&victim, b"VICTIM").expect("write victim");
        std::os::unix::fs::symlink(&victim, root.join("state.json")).expect("symlink state");
        assert!(store.read_state().is_err());
        let (bytes, verified) = verified(1, b"data", "test-key", 5);
        assert!(store.install(&verified, &bytes, fixed_now()).is_err());
        assert_eq!(std::fs::read(&victim).expect("read victim"), b"VICTIM");
        let _ = std::fs::remove_dir_all(root);
    }
}
