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
use crate::parsers::util::{mark_graph_roots_direct, toml_package_block_lines};
use crate::traits::LockfileParser;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Parses `uv.lock` files.
///
/// Local workspace/project packages (`source = { virtual/editable/directory/path
/// = ... }`) are excluded from dependency results, but their declared
/// dependencies identify direct third-party packages. If no local project
/// package is present, dependency-graph roots are treated as direct.
#[derive(Debug, Default, Clone)]
pub struct UvLockParser;

impl UvLockParser {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Deserialize)]
struct RawUvLock {
    #[serde(default)]
    package: Vec<RawUvPackage>,
}

#[derive(Deserialize)]
struct RawUvPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    source: Option<toml::Value>,
    #[serde(default)]
    dependencies: Vec<RawUvDependency>,
    #[serde(
        default,
        rename = "optional-dependencies",
        alias = "optional_dependencies"
    )]
    optional_dependencies: BTreeMap<String, Vec<RawUvDependency>>,
    #[serde(default, rename = "dev-dependencies", alias = "dev_dependencies")]
    dev_dependencies: BTreeMap<String, Vec<RawUvDependency>>,
    #[serde(default)]
    sdist: Option<RawUvArtifact>,
    #[serde(default)]
    wheels: Vec<RawUvArtifact>,
}

#[derive(Deserialize)]
struct RawUvDependency {
    name: String,
}

#[derive(Deserialize)]
struct RawUvArtifact {
    #[serde(default)]
    hash: Option<String>,
}

fn is_local_package(source: &Option<toml::Value>) -> bool {
    let Some(table) = source.as_ref().and_then(toml::Value::as_table) else {
        return false;
    };
    ["virtual", "editable", "directory", "path"]
        .iter()
        .any(|key| table.contains_key(*key))
}

fn uv_checksum(raw_pkg: &RawUvPackage) -> Option<String> {
    raw_pkg
        .sdist
        .as_ref()
        .and_then(|artifact| artifact.hash.as_deref())
        .into_iter()
        .chain(
            raw_pkg
                .wheels
                .iter()
                .filter_map(|artifact| artifact.hash.as_deref()),
        )
        .map(str::trim)
        .find(|hash| !hash.is_empty())
        .map(ToString::to_string)
}

impl LockfileParser for UvLockParser {
    fn can_parse(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|f| f.to_str())
            .map(|name| name == "uv.lock")
            .unwrap_or(false)
    }

    fn parse(&self, path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let raw_lock: RawUvLock = toml::from_str(content)
            .map_err(|e| ScaError::ParseError(path.to_path_buf(), e.to_string()))?;
        let block_lines = toml_package_block_lines(content);

        let has_local_packages = raw_lock
            .package
            .iter()
            .any(|package| is_local_package(&package.source));
        let mut direct_names = HashSet::new();
        if has_local_packages {
            for raw_pkg in &raw_lock.package {
                if !is_local_package(&raw_pkg.source) {
                    continue;
                }
                for dep in &raw_pkg.dependencies {
                    direct_names.insert(normalize_pypi_name(&dep.name));
                }
                for deps in raw_pkg.optional_dependencies.values() {
                    for dep in deps {
                        direct_names.insert(normalize_pypi_name(&dep.name));
                    }
                }
                for deps in raw_pkg.dev_dependencies.values() {
                    for dep in deps {
                        direct_names.insert(normalize_pypi_name(&dep.name));
                    }
                }
            }
        }

        let mut packages = Vec::with_capacity(raw_lock.package.len());
        for (index, raw_pkg) in raw_lock.package.iter().enumerate() {
            if is_local_package(&raw_pkg.source) {
                continue;
            }
            let Some(version) = raw_pkg.version.as_deref() else {
                return Err(ScaError::ParseError(
                    path.to_path_buf(),
                    format!("uv.lock package '{}' is missing a version", raw_pkg.name),
                ));
            };
            let is_direct =
                has_local_packages && direct_names.contains(&normalize_pypi_name(&raw_pkg.name));
            let mut pkg = Package::new(
                &raw_pkg.name,
                version,
                Ecosystem::PyPi,
                uv_checksum(raw_pkg),
                is_direct,
            );
            if let Some(line) = block_lines.get(index).copied() {
                pkg = pkg.with_line(line);
            }
            pkg.dependencies = raw_pkg
                .dependencies
                .iter()
                .map(|dep| normalize_pypi_name(&dep.name))
                .collect();
            packages.push(pkg);
        }

        if !has_local_packages {
            mark_graph_roots_direct(&mut packages);
        }

        Ok(packages)
    }
}
