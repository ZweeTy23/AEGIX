//! Strict schema validation for advisory content bundles.
//!
//! The bundle envelope, signature, expiry, version, and hash checks live in
//! `aegix-bundle`. This module only accepts declarative advisory records and
//! converts them into the SCA vulnerability database. Unknown fields,
//! unparseable semver ranges, out-of-range scores, and oversized or
//! malformed strings are rejected before any advisory is used.

use crate::db::VulnerabilityDatabase;
use crate::error::ScaError;
use crate::models::{Ecosystem, Vulnerability};
use semver::{Version, VersionReq};
use serde::Deserialize;

/// Content schema version for advisory payloads.
pub const ADVISORY_CONTENT_SCHEMA_VERSION: u32 = 1;

/// Maximum number of advisories accepted in one bundle.
pub const MAX_BUNDLE_ADVISORIES: usize = 50_000;

const MAX_ID_LEN: usize = 128;
const MAX_CVE_LEN: usize = 32;
const MAX_PACKAGE_NAME_LEN: usize = 256;
const MAX_RANGE_LEN: usize = 256;
const MAX_VERSION_LEN: usize = 64;
const MAX_SUMMARY_LEN: usize = 4096;
const MAX_DETAILS_LEN: usize = 16_384;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvisoryBundle {
    schema_version: u32,
    advisories: Vec<RawAdvisory>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdvisory {
    id: String,
    #[serde(default)]
    cve: Option<String>,
    package_name: String,
    ecosystem: Ecosystem,
    affected_range: String,
    #[serde(default)]
    fixed_version: Option<String>,
    summary: String,
    details: String,
    severity: String,
    cvss: f64,
    epss: f64,
}

/// Parse and strictly validate advisory bundle content bytes.
pub fn parse_advisory_bundle(content: &[u8]) -> Result<VulnerabilityDatabase, ScaError> {
    let raw: AdvisoryBundle = serde_json::from_slice(content)
        .map_err(|error| ScaError::InvalidBundleContent(error.to_string()))?;
    if raw.schema_version != ADVISORY_CONTENT_SCHEMA_VERSION {
        return Err(invalid(format!(
            "unsupported advisory content schema_version {} (expected {})",
            raw.schema_version, ADVISORY_CONTENT_SCHEMA_VERSION
        )));
    }
    if raw.advisories.len() > MAX_BUNDLE_ADVISORIES {
        return Err(invalid(format!(
            "advisory bundle has {} entries; limit is {}",
            raw.advisories.len(),
            MAX_BUNDLE_ADVISORIES
        )));
    }

    let mut advisories = Vec::with_capacity(raw.advisories.len());
    for (index, item) in raw.advisories.into_iter().enumerate() {
        advisories.push(validate_advisory(index, item)?);
    }
    Ok(VulnerabilityDatabase::from_advisories(advisories))
}

fn validate_advisory(index: usize, raw: RawAdvisory) -> Result<Vulnerability, ScaError> {
    validate_identifier(&raw.id, "id", MAX_ID_LEN)?;
    if let Some(cve) = &raw.cve {
        if !is_valid_cve(cve) {
            return Err(invalid(format!(
                "advisory[{index}] has invalid cve '{cve}'"
            )));
        }
    }
    validate_package_name(&raw.package_name, index)?;
    if raw.affected_range.len() > MAX_RANGE_LEN {
        return Err(invalid(format!(
            "advisory[{index}] affected_range exceeds {MAX_RANGE_LEN} characters"
        )));
    }
    VersionReq::parse(&raw.affected_range).map_err(|error| {
        invalid(format!(
            "advisory[{index}] has invalid affected_range '{}': {error}",
            raw.affected_range
        ))
    })?;
    if let Some(fixed) = &raw.fixed_version {
        if fixed.len() > MAX_VERSION_LEN {
            return Err(invalid(format!(
                "advisory[{index}] fixed_version exceeds {MAX_VERSION_LEN} characters"
            )));
        }
        Version::parse(fixed).map_err(|error| {
            invalid(format!(
                "advisory[{index}] has invalid fixed_version '{fixed}': {error}"
            ))
        })?;
    }
    validate_text(&raw.summary, "summary", MAX_SUMMARY_LEN, index)?;
    validate_text(&raw.details, "details", MAX_DETAILS_LEN, index)?;
    if !matches!(
        raw.severity.as_str(),
        "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE"
    ) {
        return Err(invalid(format!(
            "advisory[{index}] has invalid severity '{}'",
            raw.severity
        )));
    }
    if !raw.cvss.is_finite() || !(0.0..=10.0).contains(&raw.cvss) {
        return Err(invalid(format!(
            "advisory[{index}] cvss {} is outside 0.0..=10.0",
            raw.cvss
        )));
    }
    if !raw.epss.is_finite() || !(0.0..=1.0).contains(&raw.epss) {
        return Err(invalid(format!(
            "advisory[{index}] epss {} is outside 0.0..=1.0",
            raw.epss
        )));
    }

    Ok(Vulnerability {
        id: raw.id,
        cve: raw.cve,
        package_name: raw.package_name,
        ecosystem: raw.ecosystem,
        affected_range: raw.affected_range,
        fixed_version: raw.fixed_version,
        summary: raw.summary,
        details: raw.details,
        severity: raw.severity,
        cvss: raw.cvss,
        epss: raw.epss,
    })
}

fn invalid(message: String) -> ScaError {
    ScaError::InvalidBundleContent(message)
}

fn validate_identifier(value: &str, field: &str, max_len: usize) -> Result<(), ScaError> {
    if value.is_empty() || value.len() > max_len {
        return Err(invalid(format!("{field} must be 1..={max_len} characters")));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(invalid(format!(
            "{field} '{value}' contains unsupported characters"
        )));
    }
    Ok(())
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

fn validate_package_name(value: &str, index: usize) -> Result<(), ScaError> {
    if value.is_empty() || value.len() > MAX_PACKAGE_NAME_LEN {
        return Err(invalid(format!(
            "advisory[{index}] package_name must be 1..={MAX_PACKAGE_NAME_LEN} characters"
        )));
    }
    if !value.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '@' | '/' | '_' | '-' | '.' | '+' | '~' | '!')
    }) {
        return Err(invalid(format!(
            "advisory[{index}] package_name '{value}' contains unsupported characters"
        )));
    }
    Ok(())
}

fn validate_text(value: &str, field: &str, max_len: usize, index: usize) -> Result<(), ScaError> {
    if value.trim().is_empty() || value.len() > max_len {
        return Err(invalid(format!(
            "advisory[{index}] {field} must be non-empty and at most {max_len} bytes"
        )));
    }
    if value
        .chars()
        .any(|ch| ch == '\0' || (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')))
    {
        return Err(invalid(format!(
            "advisory[{index}] {field} contains control characters"
        )));
    }
    Ok(())
}
