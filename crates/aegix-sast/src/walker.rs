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

//! Directory crawler and source file discovery with cycle detection and vendor exclusions.

use aegix_core::is_regular_file_no_follow;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

use crate::context::ScanContext;

/// Determines if a directory or file entry should be excluded based on configured exclusion patterns.
fn is_excluded(entry: &DirEntry, excluded_patterns: &[String]) -> bool {
    let path_str = entry.path().to_string_lossy();
    let file_name = entry.file_name().to_string_lossy();

    for pattern in excluded_patterns {
        if file_name == pattern.as_str()
            || path_str.contains(&format!("/{}/", pattern))
            || path_str.ends_with(&format!("/{}", pattern))
        {
            return true;
        }
    }
    false
}

/// Checks if a file path matches allowed source code extensions.
pub fn is_supported_source(path: &Path, allowed_extensions: &[String]) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext_lower = ext.to_ascii_lowercase();
        allowed_extensions
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&ext_lower))
    } else {
        false
    }
}

/// Traverses the filesystem starting from `ctx.target_path` and collects valid source files.
/// Respects recursion limits, vendor exclusions, and symlink boundaries.
///
/// Size limits are enforced by the bounded reader in the engine, not silently
/// during discovery, so an oversized file becomes a reported scan failure
/// instead of an invisible coverage gap. This function stays infallible for
/// compatibility; [`crate::NativeRuleEngine`] validates the target first and
/// reports errors instead of silently scanning nothing.
pub fn collect_source_files(ctx: &ScanContext) -> Vec<PathBuf> {
    collect_source_files_strict(ctx).unwrap_or_default()
}

/// Strict discovery used by scanners: traversal and target errors are reported
/// instead of being folded into an empty (apparently clean) file list.
pub fn collect_source_files_strict(
    ctx: &ScanContext,
) -> Result<Vec<PathBuf>, aegix_core::AegixError> {
    use aegix_core::AegixError;

    let target = &ctx.target_path;
    let target_meta = fs::symlink_metadata(target).map_err(|err| {
        AegixError::Validation(format!(
            "cannot access scan target '{}': {}",
            target.display(),
            err
        ))
    })?;

    if target_meta.file_type().is_symlink() {
        return Err(AegixError::Validation(format!(
            "refusing to scan symlink target '{}'",
            target.display()
        )));
    }

    if target_meta.file_type().is_file() {
        if !is_supported_source(target, &ctx.allowed_extensions) {
            return Err(AegixError::Validation(format!(
                "unsupported source extension for target '{}'",
                target.display()
            )));
        }
        return Ok(vec![target.clone()]);
    }

    if !target_meta.file_type().is_dir() {
        return Err(AegixError::Validation(format!(
            "scan target '{}' is not a regular file or directory",
            target.display()
        )));
    }

    let mut files = Vec::new();
    let walker = WalkDir::new(target)
        .max_depth(ctx.max_depth)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !is_excluded(entry, &ctx.excluded_paths));

    for entry in walker {
        let entry = entry.map_err(|err| {
            AegixError::Io(std::io::Error::other(format!(
                "failed to traverse '{}': {}",
                target.display(),
                err
            )))
        })?;

        // Use the directory-entry type so symlinks are never followed, even
        // when they point at a supported source file.
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if !is_supported_source(path, &ctx.allowed_extensions) {
            continue;
        }
        if is_regular_file_no_follow(path) {
            files.push(path.to_path_buf());
        }
    }

    files.sort();
    Ok(files)
}
