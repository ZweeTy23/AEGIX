//! Integration tests for signed content bundles and `aegix db`.

#![deny(unsafe_code)]

use aegix_bundle::{sign_bundle, BundleDocument, BundleKind};
use base64::prelude::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aegix-db-cli-{}-{name}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn test_key(seed: u8, keyid: &str) -> (Ed25519KeyPair, PathBuf, PathBuf) {
    let pair = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("test key");
    let dir = temp_dir("keyring");
    let public_key = BASE64_STANDARD.encode(pair.public_key().as_ref());
    let keyring = json!({
        "schema_version": 1,
        "keys": [{
            "keyid": keyid,
            "algorithm": "ed25519",
            "public_key": public_key
        }]
    });
    let keyring_path = dir.join("keyring.json");
    fs::write(
        &keyring_path,
        serde_json::to_vec_pretty(&keyring).expect("keyring json"),
    )
    .expect("write keyring");
    (pair, keyring_path, dir)
}

fn advisory_content(id: &str, package: &str, affected_range: &str, fixed: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": 1,
        "advisories": [{
            "id": id,
            "cve": "CVE-2026-10001",
            "package_name": package,
            "ecosystem": "cargo",
            "affected_range": affected_range,
            "fixed_version": fixed,
            "summary": "CLI bundle test advisory",
            "details": "Advisory shipped through a signed Aegix content bundle.",
            "severity": "HIGH",
            "cvss": 7.5,
            "epss": 0.2
        }]
    }))
    .expect("advisory json")
}

#[allow(clippy::too_many_arguments)]
fn write_bundle_kind(
    path: &Path,
    pair: &Ed25519KeyPair,
    keyid: &str,
    kind: BundleKind,
    version: u64,
    content: &[u8],
    created_at: &str,
    expires_at: &str,
) {
    let doc = BundleDocument::new(kind, version, created_at, expires_at, "1.0.0", content)
        .expect("bundle doc");
    let bytes = sign_bundle(&doc, keyid, pair).expect("sign bundle");
    fs::write(path, bytes).expect("write bundle");
}

fn write_bundle(
    path: &Path,
    pair: &Ed25519KeyPair,
    keyid: &str,
    version: u64,
    content: &[u8],
    created_at: &str,
    expires_at: &str,
) {
    write_bundle_kind(
        path,
        pair,
        keyid,
        BundleKind::Advisories,
        version,
        content,
        created_at,
        expires_at,
    );
}

fn aegix() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegix"));
    command
        .env_remove("AEGIX_BUNDLE_KEYRING")
        .env_remove("AEGIX_DB_DIR")
        .env_remove("AEGIX_BUNDLE_URL");
    command
}

fn assert_success(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failure(output: &Output, what: &str, needle: &str) {
    assert!(
        !output.status.success(),
        "{what} unexpectedly succeeded\nstdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        stderr.to_lowercase().contains(&needle.to_lowercase())
            || stdout.to_lowercase().contains(&needle.to_lowercase()),
        "{what} error did not contain '{needle}'\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn db_verify_update_status_and_audit_use_installed_bundle() {
    let root = temp_dir("happy");
    let store = root.join("store");
    let (pair, keyring, keyring_dir) = test_key(21, "test-key");

    let bundle_v1 = root.join("advisories-v1.json");
    write_bundle(
        &bundle_v1,
        &pair,
        "test-key",
        1,
        &advisory_content("GHSA-cli-test-0001", "demo-lib", "< 2.0.0", "2.0.0"),
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );

    // Verify must not create the store or install anything.
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "verify",
            "--bundle",
            bundle_v1.to_str().unwrap(),
        ])
        .output()
        .expect("run db verify");
    assert_success(&output, "db verify");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Verified signed advisories bundle v1 (1 item(s))"));
    assert!(!store.exists(), "verify must not create the store");

    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            bundle_v1.to_str().unwrap(),
        ])
        .output()
        .expect("run db update v1");
    assert_success(&output, "db update v1");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Installed signed advisories bundle v1 (1 item(s))"));
    assert!(store.join("state.json").is_file());
    assert!(store.join("bundles/advisories-v1.dsse.json").is_file());

    let output = aegix()
        .args(["db", "--store", store.to_str().unwrap(), "status"])
        .output()
        .expect("run db status");
    assert_success(&output, "db status");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("advisories v1"));
    assert!(stdout.contains("content sha256:"));
    assert!(stdout.contains("test-key"));

    // The audit command consumes the installed advisory database.
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let lockfile = repo.join("Cargo.lock");
    fs::write(
        &lockfile,
        "version = 3\n\n[[package]]\nname = \"demo-lib\"\nversion = \"1.5.0\"\n",
    )
    .expect("write lockfile");

    let output = aegix()
        .args(["audit", lockfile.to_str().unwrap(), "--format", "json"])
        .env("AEGIX_DB_DIR", &store)
        .env("AEGIX_BUNDLE_KEYRING", &keyring)
        .output()
        .expect("run audit");
    assert_success(&output, "audit with installed bundle");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("GHSA-cli-test-0001"),
        "audit output did not contain bundled advisory: {stdout}"
    );

    // A newer version installs and retains the old version as last-known-good.
    let bundle_v2 = root.join("advisories-v2.json");
    write_bundle(
        &bundle_v2,
        &pair,
        "test-key",
        2,
        &advisory_content("GHSA-cli-test-0002", "demo-lib", "< 2.0.0", "2.0.0"),
        "2026-02-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            bundle_v2.to_str().unwrap(),
        ])
        .output()
        .expect("run db update v2");
    assert_success(&output, "db update v2");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Installed signed advisories bundle v2 (1 item(s))"));
    assert!(stdout.contains("Replaced v1"));
    assert!(store.join("bundles/advisories-v1.dsse.json").is_file());
    assert!(store.join("bundles/advisories-v2.dsse.json").is_file());

    let output = aegix()
        .args(["audit", lockfile.to_str().unwrap(), "--format", "json"])
        .env("AEGIX_DB_DIR", &store)
        .env("AEGIX_BUNDLE_KEYRING", &keyring)
        .output()
        .expect("run audit v2");
    assert_success(&output, "audit with v2 bundle");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GHSA-cli-test-0002"), "{stdout}");
    assert!(!stdout.contains("GHSA-cli-test-0001"), "{stdout}");

    // Rollback and same-version replay are rejected; v2 remains active.
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            bundle_v1.to_str().unwrap(),
        ])
        .output()
        .expect("run db rollback");
    assert_failure(&output, "db rollback", "not newer");
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "verify",
            "--bundle",
            bundle_v1.to_str().unwrap(),
        ])
        .output()
        .expect("run db verify rollback");
    assert_failure(&output, "db verify rollback", "not newer");
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            bundle_v2.to_str().unwrap(),
        ])
        .output()
        .expect("run db same version");
    assert_failure(&output, "db same version", "not newer");

    let output = aegix()
        .args(["audit", lockfile.to_str().unwrap(), "--format", "json"])
        .env("AEGIX_DB_DIR", &store)
        .env("AEGIX_BUNDLE_KEYRING", &keyring)
        .output()
        .expect("run audit after rollback refusal");
    assert_success(&output, "audit after rollback refusal");
    assert!(String::from_utf8_lossy(&output.stdout).contains("GHSA-cli-test-0002"));

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&keyring_dir);
}

#[test]
fn rejects_tampered_expired_untrusted_and_invalid_bundles_without_changing_state() {
    let root = temp_dir("rejections");
    let store = root.join("store");
    let (pair, keyring, keyring_dir) = test_key(22, "test-key");
    let (other_pair, _, other_keyring_dir) = test_key(23, "other-key");

    let bundle_v1 = root.join("v1.json");
    write_bundle(
        &bundle_v1,
        &pair,
        "test-key",
        1,
        &advisory_content("GHSA-cli-test-1001", "demo-lib", "< 2.0.0", "2.0.0"),
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            bundle_v1.to_str().unwrap(),
        ])
        .output()
        .expect("install v1");
    assert_success(&output, "install v1");
    let state_before = fs::read(store.join("state.json")).expect("state before");

    // Tampered envelope signature (mutating whitespace outside the
    // payload/signature is not covered by DSSE and must not be used here).
    let tampered = root.join("tampered.json");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&fs::read(&bundle_v1).expect("read v1")).expect("parse v1");
    let original_sig = envelope["signatures"][0]["sig"]
        .as_str()
        .expect("signature string")
        .to_string();
    let mut sig_bytes = BASE64_STANDARD.decode(&original_sig).expect("decode sig");
    sig_bytes[0] ^= 0x01;
    envelope["signatures"][0]["sig"] = json!(BASE64_STANDARD.encode(&sig_bytes));
    fs::write(
        &tampered,
        serde_json::to_vec(&envelope).expect("serialize tampered"),
    )
    .expect("write tampered");
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            tampered.to_str().unwrap(),
        ])
        .output()
        .expect("update tampered");
    assert_failure(&output, "tampered bundle", "verification failed");
    assert_eq!(fs::read(store.join("state.json")).unwrap(), state_before);

    // Signed by a key that is not in the supplied keyring.
    let untrusted = root.join("untrusted.json");
    write_bundle(
        &untrusted,
        &other_pair,
        "other-key",
        2,
        &advisory_content("GHSA-cli-test-1002", "demo-lib", "< 2.0.0", "2.0.0"),
        "2026-03-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            untrusted.to_str().unwrap(),
        ])
        .output()
        .expect("update untrusted");
    assert_failure(&output, "untrusted bundle", "unknown keyid");
    assert_eq!(fs::read(store.join("state.json")).unwrap(), state_before);

    // Expired bundle.
    let expired = root.join("expired.json");
    write_bundle(
        &expired,
        &pair,
        "test-key",
        2,
        &advisory_content("GHSA-cli-test-1003", "demo-lib", "< 2.0.0", "2.0.0"),
        "2019-01-01T00:00:00Z",
        "2020-01-01T00:00:00Z",
    );
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            expired.to_str().unwrap(),
        ])
        .output()
        .expect("update expired");
    assert_failure(&output, "expired bundle", "expired");
    assert_eq!(fs::read(store.join("state.json")).unwrap(), state_before);

    // Correctly signed but invalid advisory content must never be installed.
    let invalid = root.join("invalid-content.json");
    let invalid_content = serde_json::to_vec(&json!({
        "schema_version": 1,
        "advisories": [{
            "id": "GHSA-cli-test-1004",
            "package_name": "demo-lib",
            "ecosystem": "cargo",
            "affected_range": "not a range",
            "summary": "Invalid range",
            "details": "Must be rejected by the strict advisory schema.",
            "severity": "HIGH",
            "cvss": 7.5,
            "epss": 0.2
        }]
    }))
    .expect("invalid json");
    write_bundle(
        &invalid,
        &pair,
        "test-key",
        2,
        &invalid_content,
        "2026-03-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            invalid.to_str().unwrap(),
        ])
        .output()
        .expect("update invalid content");
    assert_failure(
        &output,
        "invalid content",
        "invalid advisory bundle content",
    );
    assert_eq!(fs::read(store.join("state.json")).unwrap(), state_before);
    assert!(!store.join("bundles/advisories-v2.dsse.json").exists());

    // Default pinned trust root rejects a bundle signed by a test key.
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "update",
            "--bundle",
            bundle_v1.to_str().unwrap(),
        ])
        .output()
        .expect("update with pinned root");
    assert_failure(&output, "pinned trust root", "unknown keyid");
    assert_eq!(fs::read(store.join("state.json")).unwrap(), state_before);

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&keyring_dir);
    let _ = fs::remove_dir_all(&other_keyring_dir);
}

#[test]
fn db_status_without_bundles_reports_embedded_fallback() {
    let root = temp_dir("status-empty");
    let store = root.join("store");
    let output = aegix()
        .args(["db", "--store", store.to_str().unwrap(), "status"])
        .output()
        .expect("run status");
    assert_success(&output, "empty status");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("No signed content bundles installed"));
    assert!(stdout.contains("embedded catalog"));
    assert!(!store.exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn db_update_requires_https_url_or_local_bundle() {
    let root = temp_dir("url");
    let store = root.join("store");
    let output = aegix()
        .args(["db", "--store", store.to_str().unwrap(), "update"])
        .output()
        .expect("run update without input");
    assert_failure(&output, "update without input", "provide --bundle");

    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "update",
            "--url",
            "http://example.invalid/bundle.json",
        ])
        .output()
        .expect("run update http url");
    assert_failure(&output, "http url", "https");
    assert!(!store.exists());
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn db_update_refuses_symlinked_bundle_file() {
    let root = temp_dir("bundle-symlink");
    let store = root.join("store");
    let (pair, keyring, keyring_dir) = test_key(24, "test-key");
    let real_bundle = root.join("real.json");
    write_bundle(
        &real_bundle,
        &pair,
        "test-key",
        1,
        &advisory_content("GHSA-cli-test-2001", "demo-lib", "< 2.0.0", "2.0.0"),
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );
    let link = root.join("link.json");
    std::os::unix::fs::symlink(&real_bundle, &link).expect("symlink bundle");

    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            link.to_str().unwrap(),
        ])
        .output()
        .expect("run update symlink");
    assert_failure(&output, "symlink bundle", "symbolic links");
    assert!(!store.exists());
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&keyring_dir);
}

#[test]
fn signed_unsupported_bundle_kind_is_rejected_before_install() {
    let root = temp_dir("unsupported-kind");
    let store = root.join("store");
    let (pair, keyring, keyring_dir) = test_key(25, "test-key");
    let bundle = root.join("sast-rules.json");
    write_bundle_kind(
        &bundle,
        &pair,
        "test-key",
        BundleKind::SastRules,
        1,
        br#"{"rules":[]}"#,
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            bundle.to_str().unwrap(),
        ])
        .output()
        .expect("run update unsupported kind");
    assert_failure(&output, "unsupported kind", "no content schema validator");
    assert!(!store.exists());
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&keyring_dir);
}

#[test]
fn tampered_installed_bundle_warns_and_falls_back_to_embedded_catalog() {
    let root = temp_dir("installed-tamper");
    let store = root.join("store");
    let (pair, keyring, keyring_dir) = test_key(26, "test-key");
    let bundle = root.join("v1.json");
    write_bundle(
        &bundle,
        &pair,
        "test-key",
        1,
        &advisory_content("GHSA-cli-test-3001", "demo-lib", "< 2.0.0", "2.0.0"),
        "2026-01-01T00:00:00Z",
        "2030-01-01T00:00:00Z",
    );
    let output = aegix()
        .args([
            "db",
            "--store",
            store.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "update",
            "--bundle",
            bundle.to_str().unwrap(),
        ])
        .output()
        .expect("install v1");
    assert_success(&output, "install v1");

    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let lockfile = repo.join("Cargo.lock");
    fs::write(
        &lockfile,
        "version = 3\n\n[[package]]\nname = \"demo-lib\"\nversion = \"1.5.0\"\n",
    )
    .expect("write lockfile");

    // Tamper with the installed bundle envelope after installation.
    fs::write(
        store.join("bundles/advisories-v1.dsse.json"),
        b"tampered-after-install",
    )
    .expect("tamper active bundle");

    let output = aegix()
        .args(["audit", lockfile.to_str().unwrap(), "--format", "json"])
        .env("AEGIX_DB_DIR", &store)
        .env("AEGIX_BUNDLE_KEYRING", &keyring)
        .output()
        .expect("run audit with tampered installed bundle");
    assert_success(&output, "audit fallback");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning: ignoring installed advisory bundle"),
        "missing tamper warning: {stderr}"
    );
    assert!(
        !stdout.contains("GHSA-cli-test-3001"),
        "tampered bundle advisory must not be used: {stdout}"
    );
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&keyring_dir);
}
