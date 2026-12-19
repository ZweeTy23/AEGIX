//! End-to-end tests for opt-in live OSV sync, cache fallback, and line hints.

#![deny(unsafe_code)]

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aegix-osv-cli-{}-{name}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn dead_loopback_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("http://127.0.0.1:{port}")
}

fn read_http_request(stream: &mut TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let read = stream.read(&mut buf).expect("read request");
        if read == 0 {
            panic!("connection closed before headers");
        }
        data.extend_from_slice(&buf[..read]);
        if let Some(pos) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if data.len() > 64 * 1024 {
            panic!("headers too large");
        }
    }
    let headers = String::from_utf8_lossy(&data[..header_end]).to_string();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while data.len() < header_end + content_length {
        let read = stream.read(&mut buf).expect("read body");
        if read == 0 {
            break;
        }
        data.extend_from_slice(&buf[..read]);
    }
    String::from_utf8_lossy(&data[header_end..header_end + content_length]).to_string()
}

/// Serve exactly one OSV `/v1/query` request and capture its JSON body.
fn spawn_osv_server(response: Value) -> (String, Arc<Mutex<Option<String>>>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock OSV server");
    let url = format!("http://{}", listener.local_addr().unwrap());
    let captured = Arc::new(Mutex::new(None));
    let captured_thread = Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let body = read_http_request(&mut stream);
        *captured_thread.lock().unwrap() = Some(body);
        let payload = serde_json::to_vec(&response).expect("serialize response");
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(&payload);
        let _ = stream.flush();
    });
    (url, captured, handle)
}

fn audit_command(cache: &Path, target: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegix"));
    command
        .env_remove("AEGIX_BUNDLE_KEYRING")
        .env_remove("AEGIX_BUNDLE_URL")
        .env_remove("AEGIX_OSV_CACHE")
        .env_remove("AEGIX_OSV_URL")
        .env("AEGIX_DB_DIR", cache.with_extension("empty-db"))
        .arg("audit")
        .arg(target)
        .arg("--format")
        .arg("sarif")
        .arg("--osv")
        .arg("--osv-cache")
        .arg(cache);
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

fn sarif_result<'a>(sarif: &'a Value, rule_id: &str) -> &'a Value {
    sarif["runs"][0]["results"]
        .as_array()
        .expect("results array")
        .iter()
        .find(|result| result["ruleId"] == rule_id)
        .unwrap_or_else(|| panic!("missing SARIF result for {rule_id}"))
}

#[test]
fn audit_osv_live_sync_cache_fallback_and_failures() {
    let root = temp_dir("live");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let target = repo.join("requirements.txt");
    fs::write(&target, "# header\nrequests==2.30.0\n").unwrap();
    let cache = root.join("osv-cache.json");

    let response = json!({
        "vulns": [{
            "id": "GHSA-live-test-0001",
            "summary": "Live OSV advisory for requests",
            "details": "Live OSV advisory details.",
            "aliases": ["CVE-2024-9999"],
            "database_specific": {"severity": "HIGH"},
            "severity": [{
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            }],
            "affected": [{
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]
                }]
            }]
        }]
    });
    let (url, captured, handle) = spawn_osv_server(response);

    let output = audit_command(&cache, &target)
        .arg("--osv-url")
        .arg(&url)
        .output()
        .expect("run live audit");
    assert_success(&output, "live OSV audit");
    handle.join().expect("join mock server");

    let request_body: Value = serde_json::from_str(
        &captured
            .lock()
            .unwrap()
            .take()
            .expect("captured request body"),
    )
    .expect("request body JSON");
    assert_eq!(request_body["package"]["name"], "requests");
    assert_eq!(request_body["package"]["ecosystem"], "PyPI");
    assert_eq!(request_body["version"], "2.30.0");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("OSV sync: 1 package(s)") && stderr.contains("1 refreshed"),
        "stderr: {stderr}"
    );

    let sarif: Value = serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    let live = sarif_result(&sarif, "GHSA-live-test-0001");
    let region = &live["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 2, "line hint must propagate to SARIF");
    assert_eq!(region["endLine"], 2);
    let embedded = sarif_result(&sarif, "GHSA-j8r2-6x86-q33q");
    assert_eq!(
        embedded["locations"][0]["physicalLocation"]["region"]["startLine"],
        2
    );

    // Cache records an RFC 3339 timestamp and the exact package coordinate.
    let cache_value: Value =
        serde_json::from_slice(&fs::read(&cache).expect("read cache")).expect("cache JSON");
    assert_eq!(cache_value["schema_version"], 1);
    let entry = &cache_value["entries"]["pypi:requests@2.30.0"];
    let queried_at = entry["queried_at"].as_str().expect("queried_at");
    time::OffsetDateTime::parse(queried_at, &time::format_description::well_known::Rfc3339)
        .expect("valid RFC 3339 cache timestamp");
    assert_eq!(entry["vulnerabilities"][0]["id"], "GHSA-live-test-0001");
    assert_eq!(entry["vulnerabilities"][0]["epss"], 0.0);

    // A fresh cache entry is reused without touching the (now unreachable)
    // network endpoint.
    let dead_url = dead_loopback_url();
    let output = audit_command(&cache, &target)
        .arg("--osv-url")
        .arg(&dead_url)
        .output()
        .expect("run fresh cache audit");
    assert_success(&output, "fresh cache audit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("1 cache hit(s)"), "stderr: {stderr}");
    assert!(
        !stderr.contains("live OSV refresh failed"),
        "stderr: {stderr}"
    );
    let sarif: Value = serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    assert_eq!(
        sarif_result(&sarif, "GHSA-live-test-0001")["locations"][0]["physicalLocation"]["region"]
            ["startLine"],
        2
    );

    // Make the cached entry stale, then verify offline fallback keeps the
    // finding and emits explicit warnings.
    let mut stale_cache = cache_value.clone();
    stale_cache["entries"]["pypi:requests@2.30.0"]["queried_at"] = json!("2020-01-01T00:00:00Z");
    fs::write(&cache, serde_json::to_vec_pretty(&stale_cache).unwrap()).unwrap();

    let output = audit_command(&cache, &target)
        .arg("--osv-url")
        .arg(&dead_url)
        .arg("--osv-offline")
        .output()
        .expect("run offline stale audit");
    assert_success(&output, "offline stale audit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("offline mode"), "stderr: {stderr}");
    assert!(stderr.contains("stale"), "stderr: {stderr}");
    let sarif: Value = serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    let _ = sarif_result(&sarif, "GHSA-live-test-0001");

    // Online mode with an unreachable endpoint falls back to stale cache data.
    let output = audit_command(&cache, &target)
        .arg("--osv-url")
        .arg(&dead_url)
        .output()
        .expect("run stale network failure audit");
    assert_success(&output, "stale network failure audit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("live OSV refresh failed"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("stale"), "stderr: {stderr}");
    let sarif: Value = serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    let _ = sarif_result(&sarif, "GHSA-live-test-0001");

    // A failed live sync without any cached data still succeeds using the
    // local embedded catalog, emits warnings, and does not write an empty cache.
    let uncached = root.join("uncached.json");
    let output = audit_command(&uncached, &target)
        .arg("--osv-url")
        .arg(&dead_url)
        .output()
        .expect("run uncached network failure audit");
    assert_success(&output, "uncached network failure audit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("live OSV refresh failed") && stderr.contains("no cached OSV data"),
        "stderr: {stderr}"
    );
    let sarif: Value = serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    let _ = sarif_result(&sarif, "GHSA-j8r2-6x86-q33q");
    assert!(!uncached.exists(), "failed sync must not write a cache");

    // Corrupt cache files fail closed with a clear error.
    let corrupt = root.join("corrupt-cache.json");
    fs::write(&corrupt, "{not json").unwrap();
    let output = audit_command(&corrupt, &target)
        .arg("--osv-offline")
        .output()
        .expect("run corrupt cache audit");
    assert!(!output.status.success(), "corrupt cache must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to load OSV cache"),
        "stderr: {stderr}"
    );

    // Non-loopback plain HTTP endpoints are rejected.
    let output = audit_command(&cache, &target)
        .arg("--osv-url")
        .arg("http://api.osv.dev")
        .output()
        .expect("run insecure URL audit");
    assert!(!output.status.success(), "insecure OSV URL must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("https://"), "stderr: {stderr}");

    // --osv-offline requires --osv.
    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .arg("audit")
        .arg(&target)
        .arg("--osv-offline")
        .output()
        .expect("run missing --osv");
    assert!(!output.status.success(), "--osv-offline must require --osv");

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn audit_osv_go_mod_live_sync_uses_go_coordinates_and_line_hints() {
    let root = temp_dir("go-live");
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let target = repo.join("go.mod");
    fs::write(
        &target,
        "module example.com/demo\n\ngo 1.23\n\nrequire github.com/gin-gonic/gin v1.9.0\n",
    )
    .unwrap();
    fs::write(
        repo.join("go.sum"),
        "github.com/gin-gonic/gin v1.9.0 h1:gin-hash=\n",
    )
    .unwrap();
    let cache = root.join("osv-go-cache.json");

    let response = json!({
        "vulns": [{
            "id": "GO-2024-0001",
            "summary": "Go module advisory",
            "details": "Go module advisory details.",
            "aliases": ["CVE-2024-7777"],
            "database_specific": {"severity": "HIGH"},
            "severity": [{
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"
            }],
            "affected": [{
                "package": {"ecosystem": "Go", "name": "github.com/gin-gonic/gin"},
                "ranges": [{
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "1.9.1"}]
                }]
            }]
        }]
    });
    let (url, captured, handle) = spawn_osv_server(response);

    let output = audit_command(&cache, &target)
        .arg("--osv-url")
        .arg(&url)
        .output()
        .expect("run Go live audit");
    assert_success(&output, "Go live OSV audit");
    handle.join().expect("join mock server");

    let request_body: Value = serde_json::from_str(
        &captured
            .lock()
            .unwrap()
            .take()
            .expect("captured request body"),
    )
    .expect("request body JSON");
    assert_eq!(request_body["package"]["name"], "github.com/gin-gonic/gin");
    assert_eq!(request_body["package"]["ecosystem"], "Go");
    assert_eq!(request_body["version"], "v1.9.0");

    let sarif: Value = serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
    let live = sarif_result(&sarif, "GO-2024-0001");
    let region = &live["locations"][0]["physicalLocation"]["region"];
    assert_eq!(region["startLine"], 5);
    assert_eq!(
        live["properties"]["fixedVersion"], "1.9.1",
        "live advisory should carry the OSV fixed version"
    );

    let cache_value: Value =
        serde_json::from_slice(&fs::read(&cache).expect("read cache")).expect("cache JSON");
    let entry = &cache_value["entries"]["golang:github.com/gin-gonic/gin@v1.9.0"];
    assert_eq!(entry["vulnerabilities"][0]["id"], "GO-2024-0001");
    assert_eq!(entry["vulnerabilities"][0]["affected_range"], "=v1.9.0");

    // Sibling go.sum must not be scanned separately or double-counted.
    let cache_stale = root.join("go-stale.json");
    let mut stale = cache_value.clone();
    stale["entries"]["golang:github.com/gin-gonic/gin@v1.9.0"]["queried_at"] =
        json!("2020-01-01T00:00:00Z");
    fs::write(&cache_stale, serde_json::to_vec_pretty(&stale).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_aegix"))
        .env_remove("AEGIX_BUNDLE_KEYRING")
        .env_remove("AEGIX_BUNDLE_URL")
        .env_remove("AEGIX_OSV_CACHE")
        .env_remove("AEGIX_OSV_URL")
        .env("AEGIX_DB_DIR", root.join("empty-db"))
        .args(["audit", target.to_str().unwrap(), "--format", "terminal"])
        .args(["--osv", "--osv-offline", "--osv-cache"])
        .arg(&cache_stale)
        .output()
        .expect("run Go terminal audit");
    assert_success(&output, "Go terminal audit");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GO-2024-0001"), "stdout: {stdout}");
    assert!(stdout.contains("Location:"), "stdout: {stdout}");
    assert!(stdout.contains(":5"), "stdout: {stdout}");

    fs::remove_dir_all(&root).unwrap();
}
