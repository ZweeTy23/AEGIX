use aegix_sca::models::{Ecosystem, Package};
use aegix_sca::{parse_advisory_bundle, ScaError};
use serde_json::{json, Value};

fn valid_bundle() -> Value {
    json!({
        "schema_version": 1,
        "advisories": [{
            "id": "GHSA-test-1234-5678",
            "cve": "CVE-2026-12345",
            "package_name": "demo-lib",
            "ecosystem": "cargo",
            "affected_range": "< 2.0.0",
            "fixed_version": "2.0.0",
            "summary": "Test vulnerability",
            "details": "A test advisory used to validate signed content bundle parsing.",
            "severity": "HIGH",
            "cvss": 8.1,
            "epss": 0.25
        }]
    })
}

fn parse(value: &Value) -> Result<aegix_sca::VulnerabilityDatabase, ScaError> {
    parse_advisory_bundle(&serde_json::to_vec(value).expect("json bytes"))
}

#[test]
fn parses_strict_advisory_bundle_into_database() {
    let db = parse(&valid_bundle()).expect("valid bundle");
    assert_eq!(db.advisories().len(), 1);
    assert_eq!(db.advisories()[0].id, "GHSA-test-1234-5678");

    let vulnerable = Package::new("demo-lib", "1.5.0", Ecosystem::Cargo, None, true);
    let matches = db.find_vulnerabilities(&vulnerable);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].id, "GHSA-test-1234-5678");

    let fixed = Package::new("demo-lib", "2.0.0", Ecosystem::Cargo, None, true);
    assert!(db.find_vulnerabilities(&fixed).is_empty());
}

#[test]
fn empty_advisory_bundle_is_valid() {
    let value = json!({"schema_version": 1, "advisories": []});
    let db = parse(&value).expect("empty bundle");
    assert!(db.advisories().is_empty());
}

type Mutator = Box<dyn Fn(&mut Value)>;

#[test]
fn rejects_invalid_bundle_shapes_and_fields() {
    let cases: Vec<(&str, Mutator)> = vec![
        (
            "extra top-level field",
            Box::new(|v| {
                v["extra"] = json!(true);
            }),
        ),
        (
            "extra advisory field",
            Box::new(|v| {
                v["advisories"][0]["details_url"] = json!("https://example.invalid");
            }),
        ),
        (
            "schema version",
            Box::new(|v| {
                v["schema_version"] = json!(2);
            }),
        ),
        (
            "missing required field",
            Box::new(|v| {
                v["advisories"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("summary");
            }),
        ),
        (
            "unknown ecosystem",
            Box::new(|v| {
                v["advisories"][0]["ecosystem"] = json!("maven");
            }),
        ),
        (
            "invalid affected_range",
            Box::new(|v| {
                v["advisories"][0]["affected_range"] = json!("not a semver range");
            }),
        ),
        (
            "invalid fixed_version",
            Box::new(|v| {
                v["advisories"][0]["fixed_version"] = json!("next");
            }),
        ),
        (
            "invalid cve",
            Box::new(|v| {
                v["advisories"][0]["cve"] = json!("CVE-26-1");
            }),
        ),
        (
            "bad package name",
            Box::new(|v| {
                v["advisories"][0]["package_name"] = json!("bad package name");
            }),
        ),
        (
            "control chars in summary",
            Box::new(|v| {
                v["advisories"][0]["summary"] = json!("bad\u{0000}summary");
            }),
        ),
        (
            "severity",
            Box::new(|v| {
                v["advisories"][0]["severity"] = json!("SEVERE");
            }),
        ),
        (
            "cvss high",
            Box::new(|v| {
                v["advisories"][0]["cvss"] = json!(10.5);
            }),
        ),
        (
            "cvss negative",
            Box::new(|v| {
                v["advisories"][0]["cvss"] = json!(-0.1);
            }),
        ),
        (
            "epss high",
            Box::new(|v| {
                v["advisories"][0]["epss"] = json!(1.1);
            }),
        ),
        (
            "oversized id",
            Box::new(|v| {
                v["advisories"][0]["id"] = json!("A".repeat(129));
            }),
        ),
    ];

    for (name, mutate) in cases {
        let mut value = valid_bundle();
        mutate(&mut value);
        let error = parse(&value).expect_err(&format!("case '{name}' must be rejected"));
        assert!(
            matches!(error, ScaError::InvalidBundleContent(_)),
            "case '{name}' returned unexpected error: {error}"
        );
    }
}

#[test]
fn rejects_non_json_content() {
    let error = parse_advisory_bundle(b"not json").expect_err("must reject");
    assert!(matches!(error, ScaError::InvalidBundleContent(_)));
}

#[test]
fn parses_go_advisories_in_signed_bundle_content() {
    let mut bundle = valid_bundle();
    bundle["advisories"][0]["ecosystem"] = json!("go");
    bundle["advisories"][0]["package_name"] = json!("github.com/gin-gonic/gin");
    bundle["advisories"][0]["affected_range"] = json!("< 1.9.1");
    bundle["advisories"][0]["fixed_version"] = json!("1.9.1");

    let db = parse(&bundle).expect("go advisory bundle");
    let vulnerable = Package::new(
        "github.com/gin-gonic/gin",
        "1.9.0",
        Ecosystem::Go,
        None,
        true,
    );
    assert_eq!(db.find_vulnerabilities(&vulnerable).len(), 1);
    let patched = Package::new(
        "github.com/gin-gonic/gin",
        "1.9.1",
        Ecosystem::Go,
        None,
        true,
    );
    assert!(db.find_vulnerabilities(&patched).is_empty());
}
