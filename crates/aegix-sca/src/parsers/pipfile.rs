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

use crate::error::ScaError;
use crate::models::{normalize_pypi_name, Ecosystem, Package};
use crate::parsers::util::{json_key_line, python_requirement_name, read_sibling_manifest};
use crate::traits::LockfileParser;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Parses pipenv `Pipfile.lock` files (`default` and `develop` sections).
///
/// Pipfile.lock has no dependency graph. A sibling `Pipfile` is consulted for
/// the declared `[packages]` and `[dev-packages]` names; entries not listed
/// there are marked transitive. Without a readable sibling Pipfile, all locked
/// entries are conservatively marked transitive.
#[derive(Debug, Default, Clone)]
pub struct PipfileLockParser;

impl PipfileLockParser {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Deserialize)]
struct RawPipfileLock {
    #[serde(default)]
    default: BTreeMap<String, RawPipfilePackage>,
    #[serde(default)]
    develop: BTreeMap<String, RawPipfilePackage>,
}

#[derive(Deserialize)]
struct RawPipfilePackage {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    hashes: Vec<String>,
}

fn parse_pipfile_pin(version: &str) -> Option<String> {
    let trimmed = version.trim();
    let pinned = trimmed
        .strip_prefix("===")
        .or_else(|| trimmed.strip_prefix("=="))?;
    let version = pinned.trim();
    if version.is_empty() || version.contains('*') {
        return None;
    }
    Some(version.to_string())
}

fn pipfile_direct_names(content: &str) -> Option<HashSet<String>> {
    let value: toml::Value = toml::from_str(content).ok()?;
    let mut names = HashSet::new();
    for section in ["packages", "dev-packages"] {
        if let Some(table) = value.get(section).and_then(toml::Value::as_table) {
            for key in table.keys() {
                if let Some(name) = python_requirement_name(key) {
                    names.insert(name);
                }
            }
        }
    }
    Some(names)
}

impl LockfileParser for PipfileLockParser {
    fn can_parse(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|f| f.to_str())
            .map(|name| name == "Pipfile.lock")
            .unwrap_or(false)
    }

    fn parse(&self, path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let raw_lock: RawPipfileLock = serde_json::from_str(content)
            .map_err(|e| ScaError::ParseError(path.to_path_buf(), e.to_string()))?;
        let direct_names = read_sibling_manifest(path, "Pipfile")
            .and_then(|content| pipfile_direct_names(&content));

        let mut packages = Vec::new();
        for section in [raw_lock.default, raw_lock.develop] {
            for (name, raw_pkg) in section {
                let Some(version) = raw_pkg.version.as_deref().and_then(parse_pipfile_pin) else {
                    continue;
                };
                let checksum = raw_pkg
                    .hashes
                    .iter()
                    .map(|hash| hash.trim())
                    .find(|hash| !hash.is_empty())
                    .map(ToString::to_string);
                let is_direct = direct_names
                    .as_ref()
                    .is_some_and(|names| names.contains(&normalize_pypi_name(&name)));
                let mut pkg = Package::new(&name, version, Ecosystem::PyPi, checksum, is_direct);
                if let Some(line) = json_key_line(content, &name) {
                    pkg = pkg.with_line(line);
                }
                packages.push(pkg);
            }
        }

        Ok(packages)
    }
}
