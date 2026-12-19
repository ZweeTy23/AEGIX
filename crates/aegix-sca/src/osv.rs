// Copyright 2026 Aegix Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Opt-in live OSV.dev advisory synchronization with an offline cache.
//!
//! Queries are explicit (`aegix audit --osv`) because they send dependency
//! coordinates (ecosystem, package name, version) to `api.osv.dev`. Responses
//! are normalized into [`Vulnerability`] records and cached per exact package
//! coordinate with RFC 3339 query timestamps. A fresh cache entry (24 hours)
//! is reused without network I/O; stale entries remain usable as last-known
//! data when the network is unavailable, with a warning.

use crate::error::ScaError;
use crate::models::{normalize_package_name, Ecosystem, Package, Vulnerability};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use url::Url;

/// Default public OSV API base URL.
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";

/// Cache schema version.
pub const OSV_CACHE_SCHEMA_VERSION: u32 = 1;

/// Maximum age of a cache entry before `--osv` attempts a refresh.
pub const OSV_CACHE_TTL_SECS: i64 = 24 * 60 * 60;

/// Maximum OSV cache file size accepted from disk (16 MiB).
pub const MAX_OSV_CACHE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of package entries retained in the cache.
pub const MAX_OSV_CACHE_ENTRIES: usize = 20_000;

/// Maximum vulnerabilities accepted for one package query.
pub const MAX_OSV_VULNS_PER_PACKAGE: usize = 512;

/// Maximum HTTP response body accepted from the OSV API (4 MiB).
pub const MAX_OSV_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const MAX_ID_LEN: usize = 128;
const MAX_CVE_LEN: usize = 32;
const MAX_PACKAGE_NAME_LEN: usize = 256;
const MAX_RANGE_LEN: usize = 256;
const MAX_VERSION_LEN: usize = 64;
const MAX_SUMMARY_LEN: usize = 4096;
const MAX_DETAILS_LEN: usize = 16_384;
const MAX_CACHE_KEY_LEN: usize = 512;
const MAX_WARNINGS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedPackageEntry {
    queried_at: String,
    #[serde(default)]
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OsvCacheFile {
    schema_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, CachedPackageEntry>,
}

/// Persistent per-package OSV query cache.
#[derive(Debug, Clone, Default)]
pub struct OsvCache {
    entries: BTreeMap<String, CachedPackageEntry>,
}

/// Result summary from synchronizing a package list with OSV.
#[derive(Debug, Clone, Default)]
pub struct OsvSyncReport {
    pub total_packages: usize,
    pub cache_hits: usize,
    pub refreshed: usize,
    pub stale_fallbacks: usize,
    pub missing: usize,
    pub failed_requests: usize,
    pub network_attempts: usize,
    pub modified: bool,
    pub warnings: Vec<String>,
}

impl OsvCache {
    /// Key used for an exact package coordinate.
    pub fn package_key(package: &Package) -> String {
        format!(
            "{}:{}@{}",
            package.ecosystem.tag(),
            normalize_package_name(package.ecosystem, &package.name),
            package.version
        )
    }

    /// Load and validate an OSV cache. Returns an empty cache when absent.
    pub fn load(path: &Path) -> Result<Self, ScaError> {
        let bytes = match aegix_core::read_bytes_bounded(path, MAX_OSV_CACHE_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(error) => {
                return Err(ScaError::InvalidOsvCache(format!(
                    "failed to read '{}': {error}",
                    path.display()
                )))
            }
        };
        let file: OsvCacheFile = serde_json::from_slice(&bytes)
            .map_err(|error| ScaError::InvalidOsvCache(format!("invalid JSON: {error}")))?;
        if file.schema_version != OSV_CACHE_SCHEMA_VERSION {
            return Err(ScaError::InvalidOsvCache(format!(
                "unsupported schema_version {} (expected {OSV_CACHE_SCHEMA_VERSION})",
                file.schema_version
            )));
        }
        if file.entries.len() > MAX_OSV_CACHE_ENTRIES {
            return Err(ScaError::InvalidOsvCache(format!(
                "cache has {} entries; limit is {MAX_OSV_CACHE_ENTRIES}",
                file.entries.len()
            )));
        }
        for (key, entry) in &file.entries {
            if key.is_empty() || key.len() > MAX_CACHE_KEY_LEN {
                return Err(ScaError::InvalidOsvCache(
                    "cache entry key has an invalid length".to_string(),
                ));
            }
            parse_rfc3339(&entry.queried_at).ok_or_else(|| {
                ScaError::InvalidOsvCache(format!(
                    "cache entry '{key}' has invalid queried_at '{}'",
                    entry.queried_at
                ))
            })?;
            if entry.vulnerabilities.len() > MAX_OSV_VULNS_PER_PACKAGE {
                return Err(ScaError::InvalidOsvCache(format!(
                    "cache entry '{key}' has too many vulnerabilities"
                )));
            }
            let (tag, name, version) = parse_package_key(key).ok_or_else(|| {
                ScaError::InvalidOsvCache(format!(
                    "cache entry '{key}' is not a package coordinate key"
                ))
            })?;
            let expected_ecosystem = ecosystem_from_tag(tag).ok_or_else(|| {
                ScaError::InvalidOsvCache(format!(
                    "cache entry '{key}' has unknown ecosystem tag '{tag}'"
                ))
            })?;
            let expected_range = format!("={version}");
            for vulnerability in &entry.vulnerabilities {
                validate_cached_vulnerability(vulnerability).map_err(|message| {
                    ScaError::InvalidOsvCache(format!("cache entry '{key}': {message}"))
                })?;
                if vulnerability.ecosystem != expected_ecosystem
                    || normalize_package_name(expected_ecosystem, &vulnerability.package_name)
                        != normalize_package_name(expected_ecosystem, name)
                    || vulnerability.affected_range != expected_range
                {
                    return Err(ScaError::InvalidOsvCache(format!(
                        "cache entry '{key}' contains an advisory for a different coordinate"
                    )));
                }
            }
        }
        Ok(Self {
            entries: file.entries,
        })
    }

    /// Atomically write the cache, refusing symlinked targets and non-directories.
    pub fn save(&self, path: &Path) -> Result<(), ScaError> {
        if self.entries.len() > MAX_OSV_CACHE_ENTRIES {
            return Err(ScaError::InvalidOsvCache(format!(
                "cache has {} entries; limit is {MAX_OSV_CACHE_ENTRIES}",
                self.entries.len()
            )));
        }
        let file = OsvCacheFile {
            schema_version: OSV_CACHE_SCHEMA_VERSION,
            entries: self.entries.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file)?;
        if bytes.len() as u64 > MAX_OSV_CACHE_BYTES {
            return Err(ScaError::InvalidOsvCache(format!(
                "OSV cache is {} bytes, exceeding the {MAX_OSV_CACHE_BYTES} byte limit",
                bytes.len()
            )));
        }
        ensure_parent_dir(path)?;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(ScaError::InvalidOsvCache(format!(
                    "refusing to write through symlinked OSV cache '{}'",
                    path.display()
                )));
            }
            if meta.is_dir() {
                return Err(ScaError::InvalidOsvCache(format!(
                    "OSV cache path '{}' is a directory",
                    path.display()
                )));
            }
        }
        let parent = path.parent().ok_or_else(|| {
            ScaError::InvalidOsvCache(format!("cache path '{}' has no parent", path.display()))
        })?;
        let temp = unique_temp_path(parent, "osv-cache");
        {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut handle = options.open(&temp)?;
            handle.write_all(&bytes)?;
            handle.sync_all()?;
        }
        if let Err(error) = aegix_core::safe_fs::replace_file(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(ScaError::Io(error));
        }
        sync_dir_best_effort(parent);
        Ok(())
    }

    /// Number of cached package coordinates.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return the most recent `queried_at` timestamp in the cache.
    pub fn last_updated(&self) -> Option<String> {
        self.entries
            .values()
            .filter_map(|entry| {
                parse_rfc3339(&entry.queried_at).map(|timestamp| (timestamp, &entry.queried_at))
            })
            .max_by_key(|(timestamp, _)| *timestamp)
            .map(|(_, text)| text.clone())
    }

    /// Cached vulnerabilities for an exact package coordinate.
    pub fn get(&self, package: &Package) -> Option<&[Vulnerability]> {
        self.entries
            .get(&Self::package_key(package))
            .map(|entry| entry.vulnerabilities.as_slice())
    }

    /// Clone the cached vulnerabilities for an exact package coordinate.
    pub fn find_vulnerabilities(&self, package: &Package) -> Vec<Vulnerability> {
        self.get(package).unwrap_or(&[]).to_vec()
    }

    /// Synchronize a list of scanned packages with OSV (or the offline cache).
    ///
    /// Fresh entries are reused without network I/O. When `offline` is true no
    /// request is attempted; stale or missing entries are counted in the
    /// report. On the first live request failure, remaining packages fall back
    /// to cached data instead of waiting on repeated timeouts.
    pub async fn sync(
        &mut self,
        packages: &[Package],
        client: Option<&OsvClient>,
        offline: bool,
        now: OffsetDateTime,
    ) -> OsvSyncReport {
        let mut report = OsvSyncReport::default();
        let mut unique: BTreeMap<String, &Package> = BTreeMap::new();
        for package in packages {
            unique.entry(Self::package_key(package)).or_insert(package);
        }
        report.total_packages = unique.len();

        let mut network_down = offline || client.is_none();
        if offline {
            report
                .warnings
                .push("OSV offline mode: using cached entries only".to_string());
        } else if client.is_none() {
            report
                .warnings
                .push("OSV client unavailable: using cached entries only".to_string());
        }

        for (key, package) in unique {
            let existing = self.entries.get(&key);
            if existing.is_some_and(|entry| entry_is_fresh(entry, now)) {
                report.cache_hits += 1;
                continue;
            }

            if network_down {
                if existing.is_some() {
                    report.stale_fallbacks += 1;
                } else {
                    report.missing += 1;
                }
                continue;
            }

            let Some(client) = client else {
                network_down = true;
                if existing.is_some() {
                    report.stale_fallbacks += 1;
                } else {
                    report.missing += 1;
                }
                continue;
            };

            report.network_attempts += 1;
            match client.fetch(package).await {
                Ok(vulnerabilities) => {
                    self.entries.insert(
                        key,
                        CachedPackageEntry {
                            queried_at: format_rfc3339(now),
                            vulnerabilities,
                        },
                    );
                    report.refreshed += 1;
                    report.modified = true;
                }
                Err(error) => {
                    report.failed_requests += 1;
                    network_down = true;
                    push_warning(
                        &mut report.warnings,
                        format!(
                            "live OSV refresh failed ({}); using cached/local fallback for remaining packages",
                            error
                        ),
                    );
                    if existing.is_some() {
                        report.stale_fallbacks += 1;
                    } else {
                        report.missing += 1;
                    }
                }
            }
        }

        if report.stale_fallbacks > 0 {
            push_warning(
                &mut report.warnings,
                format!(
                    "using stale OSV cache data for {} package(s)",
                    report.stale_fallbacks
                ),
            );
        }
        if report.missing > 0 {
            push_warning(
                &mut report.warnings,
                format!(
                    "no cached OSV data available for {} package(s)",
                    report.missing
                ),
            );
        }
        if report.modified {
            self.prune_to_limit();
        }
        report
    }

    fn prune_to_limit(&mut self) {
        while self.entries.len() > MAX_OSV_CACHE_ENTRIES {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| parse_rfc3339(&entry.queried_at))
                .map(|(key, _)| key.clone());
            match oldest_key {
                Some(key) => {
                    self.entries.remove(&key);
                }
                None => break,
            }
        }
    }
}

/// Parse `tag:name@version` cache keys. Package names may contain `@` (for
/// example scoped npm packages), so split the version from the right.
fn parse_package_key(key: &str) -> Option<(&str, &str, &str)> {
    let (tag, rest) = key.split_once(':')?;
    let (name, version) = rest.rsplit_once('@')?;
    if tag.is_empty() || name.is_empty() || version.is_empty() {
        return None;
    }
    Some((tag, name, version))
}

fn ecosystem_from_tag(tag: &str) -> Option<Ecosystem> {
    match tag {
        "cargo" => Some(Ecosystem::Cargo),
        "npm" => Some(Ecosystem::Npm),
        "pypi" => Some(Ecosystem::PyPi),
        "golang" => Some(Ecosystem::Go),
        _ => None,
    }
}

fn entry_is_fresh(entry: &CachedPackageEntry, now: OffsetDateTime) -> bool {
    let Some(queried_at) = parse_rfc3339(&entry.queried_at) else {
        return false;
    };
    let age = now - queried_at;
    // Tolerate minor clock skew into the future, but treat clearly future
    // timestamps as stale rather than trusting them indefinitely.
    age >= -Duration::seconds(300) && age <= Duration::seconds(OSV_CACHE_TTL_SECS)
}

fn parse_rfc3339(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).ok()
}

fn format_rfc3339(value: OffsetDateTime) -> String {
    value.format(&Rfc3339).unwrap_or_default()
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(warning);
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), ScaError> {
    let parent = path.parent().ok_or_else(|| {
        ScaError::InvalidOsvCache(format!("cache path '{}' has no parent", path.display()))
    })?;
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ScaError::InvalidOsvCache(format!(
                    "refusing to use symlinked cache directory '{}'",
                    parent.display()
                )));
            }
            if !meta.is_dir() {
                return Err(ScaError::InvalidOsvCache(format!(
                    "cache parent '{}' is not a directory",
                    parent.display()
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            let meta = fs::symlink_metadata(parent)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ScaError::InvalidOsvCache(format!(
                    "cache directory '{}' is not a real directory after creation",
                    parent.display()
                )));
            }
            Ok(())
        }
        Err(error) => Err(ScaError::Io(error)),
    }
}

fn unique_temp_path(parent: &Path, stem: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    parent.join(format!(".{stem}.{}.{}.tmp", std::process::id(), nanos))
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// Bounded HTTPS OSV API client.
#[derive(Clone)]
pub struct OsvClient {
    endpoint: Url,
    client: reqwest::Client,
}

impl std::fmt::Debug for OsvClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsvClient")
            .field("endpoint", &self.endpoint.as_str())
            .finish_non_exhaustive()
    }
}

impl OsvClient {
    /// Build a client for the OSV API base URL.
    ///
    /// Non-loopback URLs must use HTTPS and must not contain credentials,
    /// query strings, or fragments. Plain HTTP is accepted only for loopback
    /// addresses so local mirrors/tests can run without weakening remote TLS.
    pub fn new(base_url: &str) -> Result<Self, ScaError> {
        let mut url = Url::parse(base_url)
            .map_err(|error| ScaError::Osv(format!("invalid OSV API URL: {error}")))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ScaError::Osv(
                "OSV API URL must not contain embedded credentials".to_string(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(ScaError::Osv(
                "OSV API URL must not contain a query string or fragment".to_string(),
            ));
        }
        let loopback = match url.host() {
            Some(url::Host::Domain(host)) => host == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        match url.scheme() {
            "https" => {}
            "http" if loopback => {}
            _ => {
                return Err(ScaError::Osv(
                    "OSV API URL must use https:// (http:// is allowed only for loopback hosts)"
                        .to_string(),
                ))
            }
        }
        let trimmed_path = url.path().trim_end_matches('/').to_string();
        url.set_path(&format!("{trimmed_path}/v1/query"));
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .connect_timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .gzip(false)
            .deflate(false)
            .user_agent(format!("aegix/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| ScaError::Osv(format!("failed to build HTTP client: {error}")))?;
        Ok(Self {
            endpoint: url,
            client,
        })
    }

    /// Query OSV for one exact package coordinate.
    pub async fn fetch(&self, package: &Package) -> Result<Vec<Vulnerability>, ScaError> {
        let body = serde_json::json!({
            "package": {
                "name": package.name,
                "ecosystem": package.ecosystem.osv_ecosystem(),
            },
            "version": package.version,
        });
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .json(&body)
            .send()
            .await
            .map_err(|error| ScaError::Osv(format!("request failed: {error}")))?;
        if !response.status().is_success() {
            return Err(ScaError::Osv(format!(
                "OSV API returned HTTP {}",
                response.status()
            )));
        }
        if let Some(length) = response.content_length() {
            if length > MAX_OSV_RESPONSE_BYTES as u64 {
                return Err(ScaError::Osv(format!(
                    "OSV response is {length} bytes, exceeding the {MAX_OSV_RESPONSE_BYTES} byte limit"
                )));
            }
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| ScaError::Osv(format!("failed to read response: {error}")))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_OSV_RESPONSE_BYTES {
                return Err(ScaError::Osv(format!(
                    "OSV response exceeds the {MAX_OSV_RESPONSE_BYTES} byte limit"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        parse_osv_query_response(&bytes, package)
    }
}

#[derive(Deserialize)]
struct RawOsvResponse {
    #[serde(default)]
    vulns: Vec<RawOsvVuln>,
}

#[derive(Deserialize)]
struct RawOsvVuln {
    id: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<RawOsvSeverity>,
    #[serde(default)]
    affected: Vec<RawOsvAffected>,
    #[serde(default)]
    database_specific: Option<RawOsvDatabaseSpecific>,
}

#[derive(Deserialize)]
struct RawOsvSeverity {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    score: String,
}

#[derive(Deserialize)]
struct RawOsvAffected {
    #[serde(default)]
    package: Option<RawOsvPackage>,
    #[serde(default)]
    ranges: Vec<RawOsvRange>,
}

#[derive(Deserialize)]
struct RawOsvPackage {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct RawOsvRange {
    #[serde(default)]
    events: Vec<RawOsvEvent>,
}

#[derive(Deserialize)]
struct RawOsvEvent {
    #[serde(default)]
    fixed: Option<String>,
}

#[derive(Deserialize)]
struct RawOsvDatabaseSpecific {
    #[serde(default)]
    severity: Option<String>,
}

/// Parse a bounded OSV `/v1/query` response into validated advisories.
pub fn parse_osv_query_response(
    bytes: &[u8],
    package: &Package,
) -> Result<Vec<Vulnerability>, ScaError> {
    if bytes.len() > MAX_OSV_RESPONSE_BYTES {
        return Err(ScaError::Osv(format!(
            "OSV response exceeds the {MAX_OSV_RESPONSE_BYTES} byte limit"
        )));
    }
    let response: RawOsvResponse = serde_json::from_slice(bytes)
        .map_err(|error| ScaError::Osv(format!("invalid OSV JSON response: {error}")))?;
    if response.vulns.len() > MAX_OSV_VULNS_PER_PACKAGE {
        return Err(ScaError::Osv(format!(
            "OSV returned {} advisories; limit is {MAX_OSV_VULNS_PER_PACKAGE}",
            response.vulns.len()
        )));
    }
    let mut vulnerabilities = Vec::with_capacity(response.vulns.len());
    for raw in response.vulns {
        if let Some(vulnerability) = convert_osv_vulnerability(raw, package) {
            vulnerabilities.push(vulnerability);
        }
    }
    Ok(vulnerabilities)
}

fn convert_osv_vulnerability(raw: RawOsvVuln, package: &Package) -> Option<Vulnerability> {
    let id = raw.id.trim().to_string();
    if id.is_empty()
        || id.len() > MAX_ID_LEN
        || !id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return None;
    }
    let cve = raw
        .aliases
        .iter()
        .map(|alias| alias.trim())
        .find(|alias| alias.starts_with("CVE-") && is_valid_cve(alias))
        .map(ToString::to_string);

    let summary_source = raw
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|summary| !summary.is_empty())
        .unwrap_or("");
    let details_source = raw
        .details
        .as_deref()
        .map(str::trim)
        .filter(|details| !details.is_empty())
        .unwrap_or("");
    let summary = {
        let cleaned = clean_text(summary_source, MAX_SUMMARY_LEN);
        if cleaned.is_empty() {
            let fallback = clean_text(details_source, MAX_SUMMARY_LEN);
            if fallback.is_empty() {
                id.clone()
            } else {
                fallback
            }
        } else {
            cleaned
        }
    };
    let details = {
        let cleaned = clean_text(details_source, MAX_DETAILS_LEN);
        if cleaned.is_empty() {
            summary.clone()
        } else {
            cleaned
        }
    };

    let label = raw
        .database_specific
        .as_ref()
        .and_then(|specific| specific.severity.as_deref())
        .and_then(normalize_severity_label);
    let vector_score = raw
        .severity
        .iter()
        .filter(|severity| {
            severity.kind.starts_with("CVSS_V3")
                || severity.score.trim_start().starts_with("CVSS:3.")
        })
        .find_map(|severity| cvss3_base_score(&severity.score));
    // OSV entries without a recognized severity label or CVSS v3 vector are
    // still surfaced, at a neutral MEDIUM / 5.5 assessment, instead of being
    // silently dropped from the live advisory overlay.
    let (severity, cvss) = match (label, vector_score) {
        (Some(label), Some(score)) => (label.to_string(), score),
        (Some(label), None) => (label.to_string(), score_from_severity(label)),
        (None, Some(score)) => (severity_from_score(score).to_string(), score),
        (None, None) => ("MEDIUM".to_string(), 5.5),
    };

    let fixed_version = fixed_version_for(package, &raw.affected, &id);
    let affected_range = exact_semver_range(&package.version);

    Some(Vulnerability {
        id,
        cve,
        package_name: normalize_package_name(package.ecosystem, &package.name),
        ecosystem: package.ecosystem,
        affected_range,
        fixed_version,
        summary,
        details,
        severity,
        cvss,
        // The public OSV API does not provide EPSS scores. Live findings keep
        // EPSS at 0.0 rather than inventing a probability.
        epss: 0.0,
    })
}

fn fixed_version_for(
    package: &Package,
    affected: &[RawOsvAffected],
    _vuln_id: &str,
) -> Option<String> {
    let current_clean = package.version.trim().trim_start_matches('v');
    let current = Version::parse(current_clean).ok();
    let mut fixed_candidates: Vec<String> = Vec::new();

    for entry in affected {
        let Some(affected_pkg) = &entry.package else {
            continue;
        };
        if !affected_pkg.name.is_empty() {
            let affected_name = normalize_package_name(package.ecosystem, &affected_pkg.name);
            let package_name = normalize_package_name(package.ecosystem, &package.name);
            if affected_name != package_name {
                continue;
            }
        }
        if !affected_pkg.ecosystem.is_empty()
            && !ecosystem_names_match(package.ecosystem, &affected_pkg.ecosystem)
        {
            continue;
        }
        for range in &entry.ranges {
            for event in &range.events {
                if let Some(fixed) = event.fixed.as_deref() {
                    let trimmed = fixed.trim();
                    if !trimmed.is_empty() && !fixed_candidates.iter().any(|v| v == trimmed) {
                        fixed_candidates.push(trimmed.to_string());
                    }
                }
            }
        }
    }

    if let Some(current) = current {
        let mut best: Option<(Version, String)> = None;
        for candidate in fixed_candidates {
            let clean = candidate.trim().trim_start_matches('v');
            if let Ok(version) = Version::parse(clean) {
                if version > current
                    && best
                        .as_ref()
                        .is_none_or(|(best_version, _)| version < *best_version)
                {
                    best = Some((version, candidate));
                }
            }
        }
        best.map(|(_, candidate)| candidate)
    } else {
        fixed_candidates.into_iter().next()
    }
}

fn ecosystem_names_match(ecosystem: Ecosystem, raw: &str) -> bool {
    match ecosystem {
        Ecosystem::Cargo => matches!(raw, "crates.io" | "cargo" | "Rust"),
        Ecosystem::Npm => raw.eq_ignore_ascii_case("npm"),
        Ecosystem::PyPi => raw.eq_ignore_ascii_case("pypi"),
        Ecosystem::Go => raw.eq_ignore_ascii_case("go"),
    }
}

fn normalize_severity_label(label: &str) -> Option<&'static str> {
    match label.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some("CRITICAL"),
        "HIGH" => Some("HIGH"),
        "MODERATE" | "MEDIUM" => Some("MEDIUM"),
        "LOW" => Some("LOW"),
        "NONE" => Some("NONE"),
        _ => None,
    }
}

fn score_from_severity(label: &str) -> f64 {
    match label {
        "CRITICAL" => 9.5,
        "HIGH" => 7.5,
        "MEDIUM" => 5.5,
        "LOW" => 2.5,
        _ => 0.0,
    }
}

fn severity_from_score(score: f64) -> &'static str {
    if score >= 9.0 {
        "CRITICAL"
    } else if score >= 7.0 {
        "HIGH"
    } else if score >= 4.0 {
        "MEDIUM"
    } else if score > 0.0 {
        "LOW"
    } else {
        "NONE"
    }
}

fn exact_semver_range(version: &str) -> String {
    format!("={}", version.trim())
}

fn clean_text(value: &str, max_bytes: usize) -> String {
    let filtered: String = value
        .chars()
        .filter(|ch| *ch == '\n' || *ch == '\r' || *ch == '\t' || !ch.is_control())
        .collect();
    let trimmed = filtered.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].trim_end().to_string()
}

fn is_valid_cve(value: &str) -> bool {
    if value.len() > MAX_CVE_LEN {
        return false;
    }
    let mut parts = value.split('-');
    let Some(prefix) = parts.next() else {
        return false;
    };
    let Some(year) = parts.next() else {
        return false;
    };
    let Some(sequence) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    prefix == "CVE"
        && year.len() == 4
        && year.chars().all(|ch| ch.is_ascii_digit())
        && sequence.len() >= 4
        && sequence.chars().all(|ch| ch.is_ascii_digit())
}

/// Compute a CVSS v3.0/v3.1 base score from a vector string.
pub fn cvss3_base_score(vector: &str) -> Option<f64> {
    let trimmed = vector.trim();
    if !trimmed.starts_with("CVSS:3.0/") && !trimmed.starts_with("CVSS:3.1/") {
        return None;
    }
    let mut metrics: BTreeMap<&str, &str> = BTreeMap::new();
    for part in trimmed.split('/').skip(1) {
        let (key, value) = part.split_once(':')?;
        metrics.insert(key, value);
    }
    let av: f64 = match *metrics.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac: f64 = match *metrics.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let scope_changed = match *metrics.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let ui: f64 = match *metrics.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let pr: f64 = match (*metrics.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let confidentiality: f64 = match *metrics.get("C")? {
        "H" => 0.56,
        "L" => 0.22,
        "N" => 0.0,
        _ => return None,
    };
    let integrity: f64 = match *metrics.get("I")? {
        "H" => 0.56,
        "L" => 0.22,
        "N" => 0.0,
        _ => return None,
    };
    let availability: f64 = match *metrics.get("A")? {
        "H" => 0.56,
        "L" => 0.22,
        "N" => 0.0,
        _ => return None,
    };

    let iss: f64 = 1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability);
    let impact: f64 = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability: f64 = 8.22 * av * ac * pr * ui;
    let raw: f64 = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(roundup_cvss(raw))
}

fn roundup_cvss(value: f64) -> f64 {
    let int_input = (value * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.0
    } else {
        ((int_input / 10_000) as f64 + 1.0) / 10.0
    }
}

fn validate_cached_vulnerability(vulnerability: &Vulnerability) -> Result<(), String> {
    if vulnerability.id.is_empty()
        || vulnerability.id.len() > MAX_ID_LEN
        || !vulnerability
            .id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err("invalid vulnerability id".to_string());
    }
    if let Some(cve) = &vulnerability.cve {
        if !is_valid_cve(cve) {
            return Err("invalid cve".to_string());
        }
    }
    validate_bounded_text(
        &vulnerability.package_name,
        "package_name",
        MAX_PACKAGE_NAME_LEN,
    )?;
    validate_bounded_text(
        &vulnerability.affected_range,
        "affected_range",
        MAX_RANGE_LEN,
    )?;
    if let Some(fixed) = &vulnerability.fixed_version {
        validate_bounded_text(fixed, "fixed_version", MAX_VERSION_LEN)?;
    }
    validate_bounded_text(&vulnerability.summary, "summary", MAX_SUMMARY_LEN)?;
    validate_bounded_text(&vulnerability.details, "details", MAX_DETAILS_LEN)?;
    if !matches!(
        vulnerability.severity.as_str(),
        "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE"
    ) {
        return Err("invalid severity".to_string());
    }
    if !vulnerability.cvss.is_finite() || !(0.0..=10.0).contains(&vulnerability.cvss) {
        return Err("cvss outside 0.0..=10.0".to_string());
    }
    if !vulnerability.epss.is_finite() || !(0.0..=1.0).contains(&vulnerability.epss) {
        return Err("epss outside 0.0..=1.0".to_string());
    }
    Ok(())
}

fn validate_bounded_text(value: &str, field: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("{field} has invalid length"));
    }
    if value
        .chars()
        .any(|ch| ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')))
    {
        return Err(format!("{field} contains control characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_cvss3_base_scores() {
        let critical =
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").expect("score");
        assert!((critical - 9.8).abs() < 0.001, "got {critical}");

        let high = cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H").expect("score");
        assert!((high - 7.5).abs() < 0.001, "got {high}");

        let changed_scope =
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N").expect("score");
        assert!((changed_scope - 6.4).abs() < 0.001, "got {changed_scope}");

        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            Some(0.0)
        );
        assert!(cvss3_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").is_none());
        assert!(cvss3_base_score("not-a-vector").is_none());
    }

    #[test]
    fn converts_osv_response_into_advisory() {
        let package = Package::new("requests", "2.30.0", Ecosystem::PyPi, None, true);
        let body = serde_json::json!({
            "vulns": [{
                "id": "GHSA-test-1234-5678",
                "summary": "Proxy header leak",
                "details": "Long details",
                "aliases": ["CVE-2023-32681", "PYSEC-2023-74"],
                "database_specific": {"severity": "MODERATE"},
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N"}],
                "affected": [{
                    "package": {"ecosystem": "PyPI", "name": "requests"},
                    "ranges": [{
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]
                    }]
                }]
            }]
        });
        let vulnerabilities =
            parse_osv_query_response(&serde_json::to_vec(&body).unwrap(), &package).expect("parse");
        assert_eq!(vulnerabilities.len(), 1);
        let vulnerability = &vulnerabilities[0];
        assert_eq!(vulnerability.id, "GHSA-test-1234-5678");
        assert_eq!(vulnerability.cve.as_deref(), Some("CVE-2023-32681"));
        assert_eq!(vulnerability.severity, "MEDIUM");
        assert_eq!(vulnerability.fixed_version.as_deref(), Some("2.31.0"));
        assert_eq!(vulnerability.affected_range, "=2.30.0");
        assert!(
            (vulnerability.cvss - 6.1).abs() < 0.15,
            "{}",
            vulnerability.cvss
        );
        assert_eq!(vulnerability.epss, 0.0);
    }

    #[test]
    fn drops_malformed_osv_records_and_uses_label_fallback() {
        let package = Package::new("demo", "1.0.0", Ecosystem::Cargo, None, true);
        let body = serde_json::json!({
            "vulns": [
                {"id": "bad id with spaces", "summary": "x"},
                {"id": "RUSTSEC-2026-0001", "summary": "Only label", "database_specific": {"severity": "HIGH"}}
            ]
        });
        let vulnerabilities =
            parse_osv_query_response(&serde_json::to_vec(&body).unwrap(), &package).expect("parse");
        assert_eq!(vulnerabilities.len(), 1);
        assert_eq!(vulnerabilities[0].id, "RUSTSEC-2026-0001");
        assert_eq!(vulnerabilities[0].severity, "HIGH");
        assert_eq!(vulnerabilities[0].cvss, 7.5);
    }
}
