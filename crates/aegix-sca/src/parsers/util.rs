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

use crate::models::{normalize_package_name, normalize_pypi_name, Package};
use std::collections::HashSet;
use std::path::Path;

/// Ceiling for sibling manifests (pyproject.toml, Pipfile, package.json, go.sum).
const MAX_SIBLING_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Read a sibling manifest next to a lockfile using bounded, symlink-refusing I/O.
///
/// Relative lockfile paths without a directory component (for example the
/// synthetic `Path::new("poetry.lock")` used by parser tests) intentionally do
/// not resolve against the process working directory.
pub(crate) fn read_sibling_manifest(path: &Path, file_name: &str) -> Option<String> {
    let parent = path.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    let sibling = parent.join(file_name);
    aegix_core::read_to_string_bounded(&sibling, MAX_SIBLING_MANIFEST_BYTES).ok()
}

/// Find the one-based line of a JSON object key in pretty-printed content.
pub(crate) fn json_key_line(content: &str, key: &str) -> Option<usize> {
    let quoted = serde_json::to_string(key).ok()?;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix(&quoted) {
            if rest.trim_start().starts_with(':') {
                return Some(idx + 1);
            }
        }
    }
    None
}

/// Return one line hint per `[[package]]` block in a TOML lockfile.
///
/// The hint is the `name = "..."` line when present, otherwise the line of the
/// `[[package]]` header itself. Results are ordered to match serde's `package`
/// array.
pub(crate) fn toml_package_block_lines(content: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    let mut current_start: Option<usize> = None;
    let mut current_name: Option<usize> = None;
    let mut in_package_fields = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("[[package]]") {
            if let Some(start) = current_start {
                lines.push(current_name.unwrap_or(start));
            }
            current_start = Some(lineno);
            current_name = None;
            in_package_fields = true;
            continue;
        }
        let Some(start) = current_start else {
            continue;
        };
        if trimmed.starts_with('[') {
            in_package_fields = false;
            continue;
        }
        if in_package_fields && current_name.is_none() {
            if let Some((key, value)) = trimmed.split_once('=') {
                if key.trim() == "name" && !value.trim().is_empty() {
                    current_name = Some(lineno);
                }
            }
        }
        let _ = start;
    }

    if let Some(start) = current_start {
        lines.push(current_name.unwrap_or(start));
    }
    lines
}

/// Extract a normalized Python distribution name from a PEP 508 requirement.
pub(crate) fn python_requirement_name(requirement: &str) -> Option<String> {
    let trimmed = requirement.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('.') {
        return None;
    }
    let name = trimmed
        .split(|ch: char| {
            ch.is_whitespace() || matches!(ch, '<' | '>' | '=' | '!' | '~' | '[' | ';' | '@' | '(')
        })
        .next()?
        .trim();
    if name.is_empty() {
        return None;
    }
    Some(normalize_pypi_name(name))
}

/// Collect dependency keys from a TOML dependency table (`name = ...`).
pub(crate) fn collect_toml_dependency_keys(value: Option<&toml::Value>, out: &mut HashSet<String>) {
    let Some(table) = value.and_then(toml::Value::as_table) else {
        return;
    };
    for key in table.keys() {
        if key == "python" {
            continue;
        }
        if let Some(name) = python_requirement_name(key) {
            out.insert(name);
        }
    }
}

/// Mark packages that nothing else depends on as direct.
///
/// This is a fallback for lockfiles without manifest-level root dependency
/// metadata (or Cargo.lock files that do not include local workspace entries).
pub(crate) fn mark_graph_roots_direct(packages: &mut [Package]) {
    let mut referenced: HashSet<String> = HashSet::new();
    for package in packages.iter() {
        for dep in &package.dependencies {
            referenced.insert(normalize_package_name(package.ecosystem, dep));
        }
    }
    for package in packages.iter_mut() {
        package.is_direct =
            !referenced.contains(&normalize_package_name(package.ecosystem, &package.name));
    }
}
