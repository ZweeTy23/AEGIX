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
use crate::models::{Ecosystem, Package};
use crate::parsers::util::{mark_graph_roots_direct, toml_package_block_lines};
use crate::traits::LockfileParser;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct CargoLockParser;

impl CargoLockParser {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Deserialize)]
struct RawCargoLock {
    #[serde(default)]
    package: Vec<RawCargoPackage>,
}

#[derive(Deserialize)]
struct RawCargoPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    #[serde(default)]
    dependencies: Vec<String>,
}

#[derive(Clone)]
struct DependencyRef {
    name: String,
    version: Option<String>,
}

fn parse_dependency_ref(spec: &str) -> Option<DependencyRef> {
    let mut parts = spec.split_whitespace();
    let name = parts.next()?.to_string();
    let version = parts.next().map(str::to_string);
    Some(DependencyRef { name, version })
}

fn dependency_matches(refs: &[DependencyRef], name: &str, version: &str) -> bool {
    refs.iter().any(|dep| {
        dep.name == name
            && dep
                .version
                .as_deref()
                .is_none_or(|dep_version| dep_version == version)
    })
}

impl LockfileParser for CargoLockParser {
    fn can_parse(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|f| f.to_str())
            .map(|name| name == "Cargo.lock")
            .unwrap_or(false)
    }

    fn parse(&self, path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let raw_lock: RawCargoLock = toml::from_str(content)
            .map_err(|e| ScaError::ParseError(path.to_path_buf(), e.to_string()))?;
        let block_lines = toml_package_block_lines(content);

        let has_local_workspace_packages = raw_lock
            .package
            .iter()
            .any(|package| package.source.is_none());

        // In a normal Cargo.lock, workspace/local packages (source = None)
        // list the workspace's direct dependencies. External packages listed
        // there are direct; everything else is transitive. Duplicate crate
        // versions are distinguished when Cargo records the version in the
        // dependency string (for example "memchr 2.7.4").
        let mut local_direct_refs: Vec<DependencyRef> = Vec::new();
        let mut referenced_names: HashSet<String> = HashSet::new();
        for raw_pkg in &raw_lock.package {
            for spec in &raw_pkg.dependencies {
                if let Some(dep) = parse_dependency_ref(spec) {
                    referenced_names.insert(dep.name.clone());
                    if raw_pkg.source.is_none() {
                        local_direct_refs.push(dep);
                    }
                }
            }
        }

        let mut packages = Vec::with_capacity(raw_lock.package.len());
        for (index, raw_pkg) in raw_lock.package.into_iter().enumerate() {
            let is_direct = if has_local_workspace_packages {
                raw_pkg.source.is_none()
                    || dependency_matches(&local_direct_refs, &raw_pkg.name, &raw_pkg.version)
            } else {
                // A standalone/lockfile-only fixture with no workspace entry:
                // treat dependency-graph roots as direct.
                !referenced_names.contains(&raw_pkg.name)
            };

            let mut pkg = Package::new(
                raw_pkg.name,
                raw_pkg.version,
                Ecosystem::Cargo,
                raw_pkg.checksum,
                is_direct,
            );
            if let Some(line) = block_lines.get(index).copied() {
                pkg = pkg.with_line(line);
            }

            // Extract dependency package names (e.g., "memchr 2.7.4" -> "memchr")
            pkg.dependencies = raw_pkg
                .dependencies
                .into_iter()
                .filter_map(|dep| dep.split_whitespace().next().map(ToString::to_string))
                .collect();

            packages.push(pkg);
        }

        // If no package was marked direct (for example a lockfile without
        // local workspace entries), fall back to dependency-graph roots.
        if !packages.is_empty() && !packages.iter().any(|pkg| pkg.is_direct) {
            mark_graph_roots_direct(&mut packages);
        }

        Ok(packages)
    }
}
