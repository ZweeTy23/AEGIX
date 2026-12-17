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
use crate::parsers::util::{json_key_line, read_sibling_manifest};
use crate::traits::LockfileParser;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct NpmLockParser;

impl NpmLockParser {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Deserialize)]
struct RawNpmLock {
    #[serde(default)]
    packages: Option<BTreeMap<String, RawNpmPackage>>,
    #[serde(default)]
    dependencies: Option<BTreeMap<String, RawNpmV1Dependency>>,
}

#[derive(Deserialize)]
struct RawNpmPackage {
    version: Option<String>,
    integrity: Option<String>,
    #[serde(default)]
    dependencies: HashMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: HashMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: HashMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    peer_dependencies: HashMap<String, String>,
}

impl RawNpmPackage {
    fn declared_dependency_names(&self, out: &mut HashSet<String>) {
        for map in [
            &self.dependencies,
            &self.dev_dependencies,
            &self.optional_dependencies,
            &self.peer_dependencies,
        ] {
            out.extend(map.keys().cloned());
        }
    }
}

#[derive(Deserialize)]
struct RawNpmV1Dependency {
    version: String,
    integrity: Option<String>,
    #[serde(default)]
    dependencies: Option<BTreeMap<String, RawNpmV1Dependency>>,
}

fn root_package_json_direct_names(path: &Path) -> Option<HashSet<String>> {
    let content = read_sibling_manifest(path, "package.json")?;
    let value: serde_json::Value = serde_json::from_str(&content).ok()?;
    let object = value.as_object()?;
    let mut names = HashSet::new();
    for key in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if let Some(deps) = object.get(key).and_then(serde_json::Value::as_object) {
            names.extend(deps.keys().cloned());
        }
    }
    Some(names)
}

impl LockfileParser for NpmLockParser {
    fn can_parse(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|f| f.to_str())
            .map(|name| name == "package-lock.json")
            .unwrap_or(false)
    }

    fn parse(&self, path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let raw_lock: RawNpmLock = serde_json::from_str(content)
            .map_err(|e| ScaError::ParseError(path.to_path_buf(), e.to_string()))?;

        let mut packages = Vec::new();

        // 1. Try modern lockfile v2/v3 (packages map)
        if let Some(packages_map) = raw_lock.packages {
            // Root and workspace entries (keys without node_modules/) declare
            // the project's direct dependencies. This avoids treating every
            // hoisted top-level package as direct.
            let mut direct_names = HashSet::new();
            let mut has_local_entries = false;
            for (key, raw_pkg) in &packages_map {
                if !key.contains("node_modules/") {
                    has_local_entries = true;
                    raw_pkg.declared_dependency_names(&mut direct_names);
                }
            }

            for (key, raw_pkg) in packages_map {
                if key.is_empty() {
                    continue; // Skip root project definition
                }

                let Some(version) = raw_pkg.version else {
                    continue; // Workspace link entries can omit a version
                };

                // Extract package name from node_modules path
                // e.g. "node_modules/@types/node" -> "@types/node"
                // e.g. "node_modules/express/node_modules/ms" -> "ms"
                let pkg_name = if let Some(idx) = key.rfind("node_modules/") {
                    key[idx + "node_modules/".len()..].to_string()
                } else {
                    key.clone()
                };

                let top_level = key.matches("node_modules/").count() == 1;
                let is_direct = if has_local_entries {
                    top_level && direct_names.contains(&pkg_name)
                } else {
                    top_level
                };

                let mut pkg = Package::new(
                    pkg_name,
                    version,
                    Ecosystem::Npm,
                    raw_pkg.integrity,
                    is_direct,
                );
                if let Some(line) = json_key_line(content, &key) {
                    pkg = pkg.with_line(line);
                }

                pkg.dependencies = raw_pkg.dependencies.into_keys().collect();
                packages.push(pkg);
            }
        } else if let Some(deps_map) = raw_lock.dependencies {
            // 2. Fallback to v1 dependencies tree. The lockfile does not record
            // root dependency lists, so use a sibling package.json when it is
            // available; otherwise keep the legacy top-level approximation.
            let direct_names = root_package_json_direct_names(path);
            fn traverse_v1_deps(
                deps: BTreeMap<String, RawNpmV1Dependency>,
                is_direct: bool,
                direct_names: &Option<HashSet<String>>,
                content: &str,
                out: &mut Vec<Package>,
            ) {
                for (name, dep) in deps {
                    let direct = is_direct
                        && direct_names
                            .as_ref()
                            .is_none_or(|names| names.contains(&name));
                    let mut pkg =
                        Package::new(&name, &dep.version, Ecosystem::Npm, dep.integrity, direct);
                    if let Some(line) = json_key_line(content, &name) {
                        pkg = pkg.with_line(line);
                    }

                    if let Some(nested) = dep.dependencies {
                        pkg.dependencies = nested.keys().cloned().collect();
                        traverse_v1_deps(nested, false, direct_names, content, out);
                    }

                    out.push(pkg);
                }
            }

            traverse_v1_deps(deps_map, true, &direct_names, content, &mut packages);
        }

        Ok(packages)
    }
}
