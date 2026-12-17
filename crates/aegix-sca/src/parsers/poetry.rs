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
use crate::parsers::util::{
    collect_toml_dependency_keys, mark_graph_roots_direct, python_requirement_name,
    read_sibling_manifest, toml_package_block_lines,
};
use crate::traits::LockfileParser;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Parses Poetry `poetry.lock` files (lock-version 1 and 2).
///
/// Poetry lockfiles do not record the root project's dependency list, so the
/// parser consults a sibling `pyproject.toml` when present to distinguish
/// direct from transitive packages. When that file is unavailable, packages
/// that no other locked package depends on are treated as graph roots (direct).
#[derive(Debug, Default, Clone)]
pub struct PoetryLockParser;

impl PoetryLockParser {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Deserialize)]
struct RawPoetryLock {
    #[serde(default)]
    package: Vec<RawPoetryPackage>,
    #[serde(default)]
    metadata: Option<RawPoetryMetadata>,
}

#[derive(Deserialize)]
struct RawPoetryPackage {
    name: String,
    version: String,
    #[serde(default)]
    dependencies: BTreeMap<String, toml::Value>,
    #[serde(default)]
    files: Vec<RawPoetryFile>,
}

#[derive(Deserialize, Default)]
struct RawPoetryFile {
    #[serde(default)]
    hash: Option<String>,
}

#[derive(Deserialize)]
struct RawPoetryMetadata {
    #[serde(default)]
    files: BTreeMap<String, Vec<RawPoetryFile>>,
}

fn collect_pyproject_dependency_array(value: Option<&toml::Value>, names: &mut HashSet<String>) {
    if let Some(array) = value.and_then(toml::Value::as_array) {
        for item in array {
            if let Some(requirement) = item.as_str() {
                if let Some(name) = python_requirement_name(requirement) {
                    names.insert(name);
                }
            }
        }
    }
}

fn pyproject_direct_names(content: &str) -> Option<HashSet<String>> {
    let value: toml::Value = toml::from_str(content).ok()?;
    let mut names = HashSet::new();

    if let Some(poetry) = value.get("tool").and_then(|tool| tool.get("poetry")) {
        collect_toml_dependency_keys(poetry.get("dependencies"), &mut names);
        collect_toml_dependency_keys(poetry.get("dev-dependencies"), &mut names);
        if let Some(groups) = poetry.get("group").and_then(toml::Value::as_table) {
            for group in groups.values() {
                collect_toml_dependency_keys(group.get("dependencies"), &mut names);
            }
        }
    }

    if let Some(project) = value.get("project") {
        collect_pyproject_dependency_array(project.get("dependencies"), &mut names);
        if let Some(optional) = project
            .get("optional-dependencies")
            .and_then(toml::Value::as_table)
        {
            for group in optional.values() {
                collect_pyproject_dependency_array(Some(group), &mut names);
            }
        }
    }

    Some(names)
}

fn poetry_checksum(
    package: &RawPoetryPackage,
    metadata: Option<&RawPoetryMetadata>,
) -> Option<String> {
    if let Some(hash) = package
        .files
        .iter()
        .filter_map(|file| file.hash.as_deref())
        .map(str::trim)
        .find(|hash| !hash.is_empty())
    {
        return Some(hash.to_string());
    }
    let metadata = metadata?;
    let target = normalize_pypi_name(&package.name);
    let files = metadata
        .files
        .iter()
        .find_map(|(name, files)| (normalize_pypi_name(name) == target).then_some(files))?;
    files
        .iter()
        .filter_map(|file| file.hash.as_deref())
        .map(str::trim)
        .find(|hash| !hash.is_empty())
        .map(ToString::to_string)
}

impl LockfileParser for PoetryLockParser {
    fn can_parse(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|f| f.to_str())
            .map(|name| name == "poetry.lock")
            .unwrap_or(false)
    }

    fn parse(&self, path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let raw_lock: RawPoetryLock = toml::from_str(content)
            .map_err(|e| ScaError::ParseError(path.to_path_buf(), e.to_string()))?;
        let block_lines = toml_package_block_lines(content);
        let direct_names = read_sibling_manifest(path, "pyproject.toml")
            .and_then(|content| pyproject_direct_names(&content));

        let mut packages = Vec::with_capacity(raw_lock.package.len());
        for (index, raw_pkg) in raw_lock.package.iter().enumerate() {
            let hashes = poetry_checksum(raw_pkg, raw_lock.metadata.as_ref());
            let mut pkg = Package::new(
                &raw_pkg.name,
                &raw_pkg.version,
                Ecosystem::PyPi,
                hashes,
                false,
            );
            if let Some(line) = block_lines.get(index).copied() {
                pkg = pkg.with_line(line);
            }
            pkg.dependencies = raw_pkg
                .dependencies
                .keys()
                .filter(|key| key.as_str() != "python")
                .filter_map(|key| python_requirement_name(key))
                .collect();
            packages.push(pkg);
        }

        if let Some(names) = direct_names {
            for pkg in &mut packages {
                pkg.is_direct = names.contains(&pkg.name);
            }
        } else {
            mark_graph_roots_direct(&mut packages);
        }

        Ok(packages)
    }
}
