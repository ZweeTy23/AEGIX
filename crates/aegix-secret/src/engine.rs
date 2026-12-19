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

//! Core secret detection scanning engine.

use crate::entropy::calculate_shannon_entropy;
use crate::error::SecretError;
use crate::masker::mask_secret;
use crate::models::{SecretFinding, SecretRule};
use crate::rules::default_rules;
use crate::traits::SecretScanner;
use aegix_core::{read_bytes_bounded, Confidence, SarifResult, SuppressionMap};
use async_trait::async_trait;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

const MAX_FILE_SIZE_BYTES: u64 = 16 * 1024 * 1024; // 16 MB max
const BINARY_CHECK_BYTES: usize = 1024;

/// High-performance Secret Detection Engine.
#[derive(Clone, Debug)]
pub struct SecretEngine {
    rules: Vec<SecretRule>,
    excluded_paths: Vec<String>,
}

impl Default for SecretEngine {
    fn default() -> Self {
        Self {
            rules: default_rules(),
            excluded_paths: Vec::new(),
        }
    }
}

impl SecretEngine {
    /// Creates a new secret engine with custom rules.
    pub fn new(rules: Vec<SecretRule>) -> Self {
        Self {
            rules,
            excluded_paths: Vec::new(),
        }
    }

    /// Skip paths whose file name or path component matches one of these
    /// patterns. Built-in exclusions such as `.git`, `target`, and
    /// `node_modules` always apply.
    pub fn with_excluded_paths(mut self, excluded_paths: Vec<String>) -> Self {
        self.excluded_paths = excluded_paths;
        self
    }

    /// Access the registered rules.
    pub fn rules(&self) -> &[SecretRule] {
        &self.rules
    }

    /// Checks raw bytes for null characters, the standard binary-file heuristic.
    fn looks_binary(bytes: &[u8]) -> bool {
        bytes.iter().take(BINARY_CHECK_BYTES).any(|byte| *byte == 0)
    }

    /// Read and scan one regular file through the bounded, no-follow reader.
    fn scan_file_on_disk(&self, path: &Path) -> Result<Vec<SecretFinding>, SecretError> {
        let bytes = read_bytes_bounded(path, MAX_FILE_SIZE_BYTES)?;
        Ok(self.scan_bytes(path, &bytes))
    }

    /// Scan raw bytes, skipping binary-looking content.
    ///
    /// Used for targets whose content comes from something other than the
    /// working tree, such as blobs read from the git index in `--staged` mode.
    pub fn scan_bytes(&self, path: &Path, bytes: &[u8]) -> Vec<SecretFinding> {
        if Self::looks_binary(bytes) {
            return Vec::new();
        }
        // Lossy decoding keeps secrets in non-UTF-8 text visible instead of
        // silently skipping the file.
        let content = String::from_utf8_lossy(bytes);
        self.scan_file_content(path, &content)
    }

    /// Scans a single text file's contents for secret patterns and high entropy tokens.
    pub fn scan_content(&self, path: &Path, content: &str) -> Vec<SecretFinding> {
        self.scan_file_content(path, content)
    }

    /// Scans a single text file's contents for secret patterns and high entropy tokens.
    fn scan_file_content(&self, path: &Path, content: &str) -> Vec<SecretFinding> {
        let mut findings = Vec::new();
        let suppressions = SuppressionMap::parse(content);

        for (line_idx, line) in content.lines().enumerate() {
            let line_number = line_idx + 1;

            for rule in &self.rules {
                if suppressions.is_suppressed(line_number, &rule.id) {
                    continue;
                }

                for caps in rule.pattern.captures_iter(line) {
                    let (secret_text, start_offset) = if let Some(m) = caps.get(1) {
                        (m.as_str(), m.start())
                    } else if let Some(m) = caps.get(0) {
                        (m.as_str(), m.start())
                    } else {
                        continue;
                    };

                    let entropy = calculate_shannon_entropy(secret_text);
                    if let Some(min_ent) = rule.min_entropy {
                        if entropy < min_ent {
                            continue;
                        }
                    }

                    let column_number = line[..start_offset].chars().count() + 1;
                    let masked_secret = mask_secret(secret_text);
                    let message = format!(
                        "Exposed {} credential detected ({}) with Shannon entropy {:.2}",
                        rule.provider, masked_secret, entropy
                    );

                    findings.push(SecretFinding {
                        rule_id: rule.id.clone(),
                        provider: rule.provider.clone(),
                        file_path: path.to_path_buf(),
                        line_number,
                        column_number,
                        masked_secret,
                        entropy,
                        severity: rule.severity,
                        message,
                    });
                }
            }
        }

        findings
    }
}

#[async_trait]
impl SecretScanner for SecretEngine {
    async fn scan_path(&self, target: &Path) -> Result<Vec<SecretFinding>, SecretError> {
        let metadata = fs::symlink_metadata(target)?;

        if metadata.file_type().is_symlink() {
            return Err(SecretError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to follow symlink target '{}'", target.display()),
            )));
        }

        if metadata.file_type().is_file() {
            return self.scan_file_on_disk(target);
        }

        if !metadata.file_type().is_dir() {
            return Err(SecretError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "secret scan target '{}' is not a regular file or directory",
                    target.display()
                ),
            )));
        }

        let mut findings = Vec::new();
        let excluded_paths = &self.excluded_paths;
        let walker = WalkDir::new(target)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                let file_name = entry.file_name().to_string_lossy();
                if matches!(
                    file_name.as_ref(),
                    ".git" | "node_modules" | "target" | ".svn" | ".hg" | ".cargo" | "vendor"
                ) {
                    return false;
                }

                let path = entry.path().to_string_lossy();
                !excluded_paths.iter().any(|pattern| {
                    file_name == pattern.as_str()
                        || path.contains(&format!("/{pattern}/"))
                        || path.ends_with(&format!("/{pattern}"))
                })
            });

        for entry in walker {
            let entry = entry.map_err(|err| {
                SecretError::Io(std::io::Error::other(format!(
                    "failed to traverse '{}': {}",
                    target.display(),
                    err
                )))
            })?;

            // Directory-entry type is derived without following symlinks.
            if !entry.file_type().is_file() {
                continue;
            }
            findings.extend(self.scan_file_on_disk(entry.path())?);
        }

        Ok(findings)
    }

    fn to_sarif(&self, findings: &[SecretFinding]) -> Vec<SarifResult> {
        findings
            .iter()
            .map(|f| {
                let mut res = SarifResult::new(&f.rule_id, f.severity, &f.message)
                    .with_confidence(Confidence::High);
                res.add_location(
                    f.file_path.display().to_string(),
                    f.line_number,
                    Some(f.column_number),
                    Some(f.line_number),
                    Some(f.column_number + f.masked_secret.len()),
                );
                res.compute_deterministic_fingerprint();
                res
            })
            .collect()
    }
}
