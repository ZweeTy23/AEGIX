use aegix_sca::models::{Ecosystem, Package, Vulnerability};
use aegix_sca::osv::{
    OsvCache, OsvClient, MAX_OSV_RESPONSE_BYTES, MAX_OSV_VULNS_PER_PACKAGE,
    OSV_CACHE_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aegix-sca-osv-{}-{name}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn rfc3339(timestamp: OffsetDateTime) -> String {
    timestamp.format(&Rfc3339).unwrap()
}

fn vulnerability(id: &str, package: &str, range: &str) -> Vulnerability {
    Vulnerability {
        id: id.to_string(),
        cve: Some("CVE-2024-10001".to_string()),
        package_name: package.to_string(),
        ecosystem: Ecosystem::PyPi,
        affected_range: range.to_string(),
        fixed_version: Some("2.31.0".to_string()),
        summary: "Test OSV advisory".to_string(),
        details: "Test OSV advisory details".to_string(),
        severity: "HIGH".to_string(),
        cvss: 7.5,
        epss: 0.0,
    }
}

fn cache_json(entries: Value) -> Value {
    json!({
        "schema_version": OSV_CACHE_SCHEMA_VERSION,
        "entries": entries,
    })
}

fn entry(queried_at: &str, id: &str, package: &str, version: &str) -> Value {
    json!({
        "queried_at": queried_at,
        "vulnerabilities": [vulnerability(id, package, &format!("={version}"))],
    })
}

fn write_json(dir: &Path, name: &str, value: &Value) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    path
}

#[test]
fn osv_cache_roundtrip_and_strict_validation() {
    let dir = temp_dir("cache");
    let now = rfc3339(OffsetDateTime::now_utc());
    let value = cache_json(json!({
        "pypi:requests@2.30.0": entry(&now, "GHSA-test-0001", "requests", "2.30.0")
    }));
    let path = write_json(&dir, "cache.json", &value);

    let cache = OsvCache::load(&path).expect("load cache");
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.last_updated().as_deref(), Some(now.as_str()));
    let package = Package::new("requests", "2.30.0", Ecosystem::PyPi, None, true);
    assert_eq!(cache.find_vulnerabilities(&package).len(), 1);
    assert_eq!(OsvCache::package_key(&package), "pypi:requests@2.30.0");
    assert_eq!(
        cache.find_vulnerabilities(&Package::new(
            "requests",
            "2.31.0",
            Ecosystem::PyPi,
            None,
            true
        )),
        vec![]
    );

    let saved_path = dir.join("saved.json");
    cache.save(&saved_path).expect("save cache");
    let reloaded = OsvCache::load(&saved_path).expect("reload cache");
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded.last_updated().as_deref(), Some(now.as_str()));

    // Strict validation cases.
    let invalid_json = dir.join("bad.json");
    fs::write(&invalid_json, "{not json").unwrap();
    assert!(OsvCache::load(&invalid_json)
        .unwrap_err()
        .to_string()
        .contains("Invalid OSV cache"));

    let bad_schema = cache_json(
        json!({ "pypi:requests@2.30.0": entry(&now, "GHSA-test-0001", "requests", "2.30.0") }),
    );
    let mut bad_schema = bad_schema;
    bad_schema["schema_version"] = json!(99);
    let bad_schema_path = write_json(&dir, "bad-schema.json", &bad_schema);
    assert!(OsvCache::load(&bad_schema_path)
        .unwrap_err()
        .to_string()
        .contains("unsupported schema_version"));

    let unknown_field = json!({
        "schema_version": 1,
        "entries": {},
        "unexpected": true
    });
    let unknown_path = write_json(&dir, "unknown.json", &unknown_field);
    assert!(OsvCache::load(&unknown_path).is_err());

    let bad_timestamp = cache_json(json!({
        "pypi:requests@2.30.0": entry("yesterday", "GHSA-test-0001", "requests", "2.30.0")
    }));
    let bad_ts_path = write_json(&dir, "bad-ts.json", &bad_timestamp);
    assert!(OsvCache::load(&bad_ts_path)
        .unwrap_err()
        .to_string()
        .contains("queried_at"));

    let mut bad_cvss = entry(&now, "GHSA-test-0001", "requests", "2.30.0");
    bad_cvss["vulnerabilities"][0]["cvss"] = json!(11.0);
    let bad_cvss_path = write_json(
        &dir,
        "bad-cvss.json",
        &cache_json(json!({ "pypi:requests@2.30.0": bad_cvss })),
    );
    assert!(OsvCache::load(&bad_cvss_path)
        .unwrap_err()
        .to_string()
        .contains("cvss"));

    let mut bad_severity = entry(&now, "GHSA-test-0001", "requests", "2.30.0");
    bad_severity["vulnerabilities"][0]["severity"] = json!("URGENT");
    let bad_sev_path = write_json(
        &dir,
        "bad-severity.json",
        &cache_json(json!({ "pypi:requests@2.30.0": bad_severity })),
    );
    assert!(OsvCache::load(&bad_sev_path)
        .unwrap_err()
        .to_string()
        .contains("severity"));

    let wrong_coordinate = cache_json(json!({
        "pypi:requests@2.30.0": {
            "queried_at": now,
            "vulnerabilities": [vulnerability("GHSA-test-0001", "urllib3", "< 9.0.0")]
        }
    }));
    let wrong_coord_path = write_json(&dir, "wrong-coordinate.json", &wrong_coordinate);
    assert!(OsvCache::load(&wrong_coord_path)
        .unwrap_err()
        .to_string()
        .contains("different coordinate"));

    // Scoped npm package names contain '@'; the key parser splits the version
    // from the right.
    let scoped_entry = json!({
        "queried_at": now,
        "vulnerabilities": [{
            "id": "GHSA-npm-scope-0001",
            "cve": null,
            "package_name": "@scope/pkg",
            "ecosystem": "npm",
            "affected_range": "=1.0.0",
            "fixed_version": "1.0.1",
            "summary": "Scoped advisory",
            "details": "Scoped advisory details",
            "severity": "HIGH",
            "cvss": 7.5,
            "epss": 0.0
        }]
    });
    let scoped_path = write_json(
        &dir,
        "scoped.json",
        &cache_json(json!({ "npm:@scope/pkg@1.0.0": scoped_entry })),
    );
    let scoped_cache = OsvCache::load(&scoped_path).expect("load scoped cache");
    let scoped_pkg = Package::new("@scope/pkg", "1.0.0", Ecosystem::Npm, None, true);
    assert_eq!(scoped_cache.find_vulnerabilities(&scoped_pkg).len(), 1);

    #[cfg(unix)]
    {
        let target = dir.join("real-cache.json");
        fs::write(&target, b"{}").unwrap();
        let link = dir.join("link-cache.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = OsvCache::default().save(&link).unwrap_err();
        assert!(error.to_string().contains("symlink"));
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn osv_sync_reuses_fresh_cache_without_network() {
    let dir = temp_dir("fresh");
    let now_dt = OffsetDateTime::now_utc();
    let now = rfc3339(now_dt);
    let path = write_json(
        &dir,
        "cache.json",
        &cache_json(
            json!({ "pypi:requests@2.30.0": entry(&now, "GHSA-test-0001", "requests", "2.30.0") }),
        ),
    );
    let mut cache = OsvCache::load(&path).unwrap();
    let client = OsvClient::new("http://127.0.0.1:9").expect("loopback client");
    let package = Package::new("requests", "2.30.0", Ecosystem::PyPi, None, true);
    let report = cache
        .sync(std::slice::from_ref(&package), Some(&client), false, now_dt)
        .await;
    assert_eq!(report.total_packages, 1);
    assert_eq!(report.cache_hits, 1);
    assert_eq!(report.refreshed, 0);
    assert_eq!(report.failed_requests, 0);
    assert_eq!(report.network_attempts, 0);
    assert!(!report.modified);
    assert_eq!(cache.find_vulnerabilities(&package).len(), 1);

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn osv_sync_offline_stale_fallback_warns_and_preserves_data() {
    let dir = temp_dir("stale-offline");
    let stale = "2020-01-01T00:00:00Z";
    let path = write_json(
        &dir,
        "cache.json",
        &cache_json(
            json!({ "pypi:requests@2.30.0": entry(stale, "GHSA-test-0001", "requests", "2.30.0") }),
        ),
    );
    let mut cache = OsvCache::load(&path).unwrap();
    let package = Package::new("requests", "2.30.0", Ecosystem::PyPi, None, true);
    let report = cache
        .sync(
            std::slice::from_ref(&package),
            None,
            true,
            OffsetDateTime::now_utc(),
        )
        .await;
    assert_eq!(report.cache_hits, 0);
    assert_eq!(report.stale_fallbacks, 1);
    assert_eq!(report.missing, 0);
    assert_eq!(report.network_attempts, 0);
    assert!(!report.modified);
    assert!(report.warnings.iter().any(|w| w.contains("offline")));
    assert!(report.warnings.iter().any(|w| w.contains("stale")));
    assert_eq!(cache.find_vulnerabilities(&package).len(), 1);

    // Missing coordinates are reported but do not remove existing data.
    let other = Package::new("flask", "2.3.1", Ecosystem::PyPi, None, true);
    let report = cache
        .sync(
            std::slice::from_ref(&other),
            None,
            true,
            OffsetDateTime::now_utc(),
        )
        .await;
    assert_eq!(report.missing, 1);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("no cached OSV data")));

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn osv_sync_network_failure_falls_back_to_stale_cache_and_stops_retrying() {
    let dir = temp_dir("network-failure");
    let stale = "2020-01-01T00:00:00Z";
    let path = write_json(
        &dir,
        "cache.json",
        &cache_json(json!({
            "pypi:requests@2.30.0": entry(stale, "GHSA-test-0001", "requests", "2.30.0"),
            "pypi:urllib3@2.0.6": entry(stale, "GHSA-test-0002", "urllib3", "2.0.6"),
        })),
    );
    let mut cache = OsvCache::load(&path).unwrap();
    let client = OsvClient::new("http://127.0.0.1:9").expect("loopback client");
    let packages = vec![
        Package::new("requests", "2.30.0", Ecosystem::PyPi, None, true),
        Package::new("urllib3", "2.0.6", Ecosystem::PyPi, None, true),
    ];
    let report = cache
        .sync(&packages, Some(&client), false, OffsetDateTime::now_utc())
        .await;
    assert_eq!(report.total_packages, 2);
    assert_eq!(
        report.network_attempts, 1,
        "must stop after first network failure"
    );
    assert_eq!(report.failed_requests, 1);
    assert_eq!(report.stale_fallbacks, 2);
    assert_eq!(report.refreshed, 0);
    assert!(!report.modified);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("live OSV refresh failed")));
    assert!(report.warnings.iter().any(|w| w.contains("stale")));
    for package in &packages {
        assert_eq!(cache.find_vulnerabilities(package).len(), 1);
    }

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn osv_client_enforces_transport_rules() {
    assert!(OsvClient::new("https://api.osv.dev").is_ok());
    assert!(OsvClient::new("http://127.0.0.1:1234").is_ok());
    assert!(OsvClient::new("http://[::1]:1234").is_ok());
    assert!(OsvClient::new("http://localhost:1234").is_ok());

    for (url, needle) in [
        ("http://api.osv.dev", "https"),
        ("https://user:pass@api.osv.dev", "credentials"),
        ("https://api.osv.dev/v1?x=1", "query"),
        ("https://api.osv.dev/#frag", "query"),
        ("not-a-url", "invalid OSV API URL"),
    ] {
        let error = OsvClient::new(url).unwrap_err().to_string();
        assert!(error.contains(needle), "url {url}: {error}");
    }
}

#[test]
fn osv_response_parser_handles_missing_severity_and_limits() {
    let package = Package::new("requests", "2.30.0", Ecosystem::PyPi, None, true);
    let body = json!({
        "vulns": [{
            "id": "PYSEC-2024-1",
            "details": "Details fallback summary",
            "affected": [{
                "package": {"ecosystem": "PyPI", "name": "Requests"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.31.0"}]}]
            }]
        }]
    });
    let parsed =
        aegix_sca::osv::parse_osv_query_response(&serde_json::to_vec(&body).unwrap(), &package)
            .expect("parse response");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].severity, "MEDIUM");
    assert!((parsed[0].cvss - 5.5).abs() < f64::EPSILON);
    assert_eq!(parsed[0].summary, "Details fallback summary");
    assert_eq!(parsed[0].package_name, "requests");
    assert_eq!(parsed[0].affected_range, "=2.30.0");
    assert_eq!(parsed[0].epss, 0.0);

    let many: Vec<Value> = (0..=MAX_OSV_VULNS_PER_PACKAGE)
        .map(|index| {
            json!({
                "id": format!("GHSA-test-{index:04}"),
                "summary": "Too many",
                "database_specific": {"severity": "LOW"}
            })
        })
        .collect();
    let too_many = json!({ "vulns": many });
    let error =
        aegix_sca::osv::parse_osv_query_response(&serde_json::to_vec(&too_many).unwrap(), &package)
            .unwrap_err();
    assert!(error.to_string().contains("limit"));

    let oversized = vec![b' '; MAX_OSV_RESPONSE_BYTES + 1];
    let error = aegix_sca::osv::parse_osv_query_response(&oversized, &package).unwrap_err();
    assert!(error.to_string().contains("byte limit"));
}
