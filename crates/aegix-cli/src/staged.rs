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

//! Staged-only scanning for pre-commit use (`aegix scan --staged`).
//!
//! Only blobs that are staged in the git index are inspected, so a pre-commit
//! hook blocks secrets and vulnerabilities in the change about to be committed
//! without scanning the whole working tree. Blob content is read from the
//! object database by object id rather than from the working tree, so an
//! unstaged edit cannot hide what is actually staged and a symlink in the
//! working tree is never followed.

use aegix_core::SarifResult;
use aegix_proc::{execute_process, ProcessOptions};
use aegix_sast::{is_supported_source, NativeRuleEngine, ScanContext, SeverityThreshold};
use aegix_secret::{SecretEngine, SecretScanner};
use anyhow::{anyhow, bail, Context as _, Result};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Hard ceiling for one staged blob, matching the secret engine's file limit.
pub const MAX_STAGED_BLOB_BYTES: usize = 16 * 1024 * 1024;

/// Ceiling for command output from git metadata queries.
const GIT_METADATA_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Timeout applied to each local git invocation.
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Built-in directories skipped by the on-disk secret walker.
const SECRET_BUILTIN_EXCLUDES: [&str; 7] = [
    ".git",
    "node_modules",
    "target",
    ".svn",
    ".hg",
    ".cargo",
    "vendor",
];

/// One staged blob from the git index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedEntry {
    /// Path relative to the scan target directory, as reported by git.
    pub relative_path: PathBuf,
    /// Object id of the staged blob in the git object database.
    pub blob_oid: String,
}

/// Run a local git command without inheriting ambient secrets.
async fn run_git(target: &Path, args: &[&str], max_output_bytes: usize) -> Result<String> {
    let output = execute_process(
        ProcessOptions::new("git", args.iter().map(|arg| (*arg).to_string()).collect())
            .with_current_dir(target.to_path_buf())
            .with_timeout(GIT_TIMEOUT)
            .with_max_output(max_output_bytes),
    )
    .await
    .map_err(|err| anyhow!("failed to run git {}: {err}", args.join(" ")))?;

    if output.truncated {
        bail!(
            "git {} produced more than {} bytes of output",
            args.join(" "),
            max_output_bytes
        );
    }

    if !output.is_success() {
        let stderr = output.stderr.trim();
        let detail = if stderr.is_empty() {
            format!("exit code {:?}", output.exit_code)
        } else {
            stderr.to_string()
        };
        bail!("git {} failed: {detail}", args.join(" "));
    }

    Ok(output.stdout)
}

/// Parse the NUL-delimited output of `git diff --cached --raw -z --no-renames`.
pub fn parse_staged_raw(raw: &str) -> Result<Vec<StagedEntry>> {
    let mut entries = Vec::new();
    let mut parts = raw.split('\0');

    while let Some(meta) = parts.next() {
        if meta.is_empty() {
            break;
        }

        let path = parts
            .next()
            .ok_or_else(|| anyhow!("malformed git diff output: missing path after '{meta}'"))?;

        // Format: :<oldmode> <newmode> <oldsha> <newsha> <status>
        let fields: Vec<&str> = meta.split(' ').filter(|field| !field.is_empty()).collect();
        if fields.len() < 5 || !fields[0].starts_with(':') {
            bail!("malformed git diff record: '{meta}'");
        }

        let new_mode = fields[1];
        let blob_oid = fields[3];
        let status = fields[4];

        // Only added, copied, modified, or renamed entries still have content
        // in the index. Deletions are excluded by --diff-filter=ACMR.
        if !matches!(status, "A" | "M" | "C" | "R") {
            bail!("unexpected git diff status '{status}' for '{path}'");
        }

        if !matches!(blob_oid.len(), 40 | 64) || !blob_oid.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("invalid object id '{blob_oid}' in git diff output");
        }

        // Symlinks (120000) and submodules (160000) have no regular file
        // content to scan; only ordinary and executable file modes are read.
        if !matches!(new_mode, "100644" | "100755") {
            continue;
        }

        let relative_path = validate_relative_path(path)?;
        entries.push(StagedEntry {
            relative_path,
            blob_oid: blob_oid.to_string(),
        });
    }

    Ok(entries)
}

/// Reject absolute paths or parent-directory traversal in git-supplied paths.
fn validate_relative_path(path: &str) -> Result<PathBuf> {
    if path.is_empty() {
        bail!("empty path in git diff output");
    }
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        bail!("absolute path '{path}' in git diff output");
    }
    for component in candidate.components() {
        match component {
            Component::Normal(_) => {}
            _ => bail!("unsafe path component in git diff output: '{path}'"),
        }
    }
    Ok(candidate.to_path_buf())
}

/// List blobs staged in the git index beneath `target`.
pub async fn list_staged_entries(target: &Path) -> Result<Vec<StagedEntry>> {
    let metadata = std::fs::symlink_metadata(target)
        .with_context(|| format!("cannot access scan target '{}'", target.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("refusing to scan symlink target '{}'", target.display());
    }
    if !metadata.file_type().is_dir() {
        bail!(
            "--staged requires a directory scan target, got '{}'",
            target.display()
        );
    }

    let raw = run_git(
        target,
        &[
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--diff-filter=ACMR",
            "--relative",
        ],
        GIT_METADATA_OUTPUT_BYTES,
    )
    .await
    .with_context(|| format!("failed to read staged changes under '{}'", target.display()))?;

    parse_staged_raw(&raw)
}

/// Read one staged blob by object id from the git object database.
pub async fn read_staged_blob(target: &Path, entry: &StagedEntry) -> Result<Vec<u8>> {
    let stdout = run_git(
        target,
        &["cat-file", "blob", &entry.blob_oid],
        MAX_STAGED_BLOB_BYTES + 1,
    )
    .await
    .with_context(|| {
        format!(
            "failed to read staged blob for '{}'",
            entry.relative_path.display()
        )
    })?;

    let bytes = stdout.into_bytes();
    if bytes.len() > MAX_STAGED_BLOB_BYTES {
        bail!(
            "staged file '{}' exceeds the {} byte limit",
            entry.relative_path.display(),
            MAX_STAGED_BLOB_BYTES
        );
    }
    Ok(bytes)
}

/// Returns true when any path component matches one of the exclusion names.
fn is_excluded(relative_path: &Path, patterns: &[String]) -> bool {
    relative_path.components().any(|component| match component {
        Component::Normal(name) => patterns
            .iter()
            .any(|pattern| name.to_string_lossy() == pattern.as_str()),
        _ => false,
    })
}

/// Scan only the blobs staged in the git index under `target`.
///
/// Returns `(sast_findings, secret_findings)` as SARIF results. Callers decide
/// which engines are enabled; files outside each engine's normal coverage
/// rules are skipped exactly as they would be for a full tree scan.
pub async fn scan_staged(
    target: &Path,
    exclude: &[String],
    min_severity: Option<&str>,
    sast_engine: &NativeRuleEngine,
    secret_engine: &SecretEngine,
    run_sast: bool,
    run_secrets: bool,
) -> Result<(Vec<SarifResult>, Vec<SarifResult>)> {
    let entries = list_staged_entries(target).await?;

    let mut ctx = ScanContext::new(target);
    ctx.excluded_paths.extend(exclude.iter().cloned());
    let threshold = min_severity.and_then(SeverityThreshold::parse);

    let secret_builtin: Vec<String> = SECRET_BUILTIN_EXCLUDES
        .iter()
        .map(|name| (*name).to_string())
        .chain(exclude.iter().cloned())
        .collect();

    let mut sast_results = Vec::new();
    let mut secret_results = Vec::new();

    for entry in entries {
        let relative_path = &entry.relative_path;

        let sast_wanted = run_sast
            && !is_excluded(relative_path, &ctx.excluded_paths)
            && is_supported_source(relative_path, &ctx.allowed_extensions);
        let secrets_wanted = run_secrets && !is_excluded(relative_path, &secret_builtin);

        if !sast_wanted && !secrets_wanted {
            continue;
        }

        let bytes = read_staged_blob(target, &entry).await?;
        let display_path = target.join(relative_path);
        let display = display_path.to_string_lossy().to_string();

        if secrets_wanted {
            let findings = secret_engine.scan_bytes(&display_path, &bytes);
            secret_results.extend(secret_engine.to_sarif(&findings));
        }

        if sast_wanted {
            // Source files are normally UTF-8; lossy decoding keeps scanning
            // deterministic instead of skipping the staged entry.
            let content = String::from_utf8_lossy(&bytes);
            let mut results = sast_engine.scan_file_content(&display, &content);
            if let Some(threshold) = threshold {
                results.retain(|result| threshold.matches(&result.level));
            }
            sast_results.extend(results);
        }
    }

    Ok((sast_results, secret_results))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_added_and_modified_entries() {
        let first = "a".repeat(40);
        let second = "b".repeat(40);
        let raw = format!(
            ":000000 100644 0000000 {first} A\0dir/a.env\0\
             :100644 100755 {first} {second} M\0tool.sh\0"
        );
        let entries = parse_staged_raw(&raw).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].relative_path, PathBuf::from("dir/a.env"));
        assert_eq!(entries[0].blob_oid, first);
        assert_eq!(entries[1].relative_path, PathBuf::from("tool.sh"));
        assert_eq!(entries[1].blob_oid, second);
    }

    #[test]
    fn skips_symlink_and_submodule_modes() {
        let oid = "a".repeat(40);
        let raw = format!(
            ":000000 120000 0000000 {oid} A\0link\0\
             :000000 160000 0000000 {oid} A\0sub\0\
             :000000 100644 0000000 {oid} A\0real\0"
        );
        let entries = parse_staged_raw(&raw).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].relative_path, PathBuf::from("real"));
    }

    #[test]
    fn rejects_parent_and_absolute_paths() {
        let oid = "b".repeat(40);
        let parent = format!(":000000 100644 0000000 {oid} A\0../escape\0");
        assert!(parse_staged_raw(&parent).is_err());
        let absolute = format!(":000000 100644 0000000 {oid} A\0/etc/passwd\0");
        assert!(parse_staged_raw(&absolute).is_err());
    }

    #[test]
    fn rejects_non_hex_object_ids() {
        let raw = ":000000 100644 0000000 not-a-sha A\0file\0";
        assert!(parse_staged_raw(raw).is_err());
    }

    #[test]
    fn rejects_malformed_records() {
        assert!(parse_staged_raw("garbage\0file\0").is_err());
        assert!(parse_staged_raw(":000000 100644 0000000\0file\0").is_err());
        assert!(
            parse_staged_raw(&format!(":000000 100644 0000000 {} A\0", "c".repeat(40))).is_err()
        );
    }

    #[test]
    fn exclusion_matches_any_path_component() {
        let patterns = vec!["fixtures".to_string()];
        assert!(is_excluded(Path::new("fixtures/bad.env"), &patterns));
        assert!(is_excluded(Path::new("src/fixtures/bad.env"), &patterns));
        assert!(!is_excluded(
            Path::new("src/fixture-map/bad.env"),
            &patterns
        ));
    }
}
