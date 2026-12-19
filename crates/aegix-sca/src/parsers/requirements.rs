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
use crate::traits::LockfileParser;
use std::path::Path;

/// Parses pip `requirements*.txt` files.
///
/// Only pinned requirements (`name==version` or `name===version`) can be
/// matched against advisories without resolving the dependency graph, so
/// unpinned entries are skipped. Environment markers, extras, inline
/// `--hash` options, comments, and line continuations are handled.
#[derive(Debug, Default, Clone)]
pub struct RequirementsTxtParser;

impl RequirementsTxtParser {
    pub fn new() -> Self {
        Self
    }
}

impl LockfileParser for RequirementsTxtParser {
    fn can_parse(&self, path: &Path) -> bool {
        let Some(name) = path.file_name().and_then(|f| f.to_str()) else {
            return false;
        };

        if name == "requirements.txt" {
            return true;
        }

        if name.starts_with("requirements") && name.ends_with(".txt") {
            return true;
        }

        // Common layout: `requirements/base.txt`, `requirements/prod.txt`.
        path.parent()
            .and_then(|parent| parent.file_name())
            .and_then(|dir| dir.to_str())
            .map(|dir| dir == "requirements" && name.ends_with(".txt"))
            .unwrap_or(false)
    }

    fn parse(&self, _path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let mut packages = Vec::new();

        for (line_no, line) in logical_lines(content) {
            let line = strip_comment(&line);
            let line = line.trim();
            if line.is_empty() || line.starts_with('-') {
                // Options (`--index-url`, `-r`, `-e`, ...) and editable
                // installs are not pinned dependency records.
                continue;
            }
            if line.starts_with("git+")
                || line.starts_with("hg+")
                || line.starts_with("svn+")
                || line.starts_with("bzr+")
                || line.starts_with("http://")
                || line.starts_with("https://")
                || line.starts_with("file:")
            {
                continue;
            }

            let (requirement, checksum) = split_hash_option(line);
            let requirement = requirement.split(';').next().unwrap_or("").trim();
            let Some((name, version)) = parse_pinned_requirement(requirement) else {
                continue;
            };

            packages.push(
                Package::new(name, version, Ecosystem::PyPi, checksum, true).with_line(line_no),
            );
        }

        // A requirements file with no usable pins is still a valid file; it
        // simply produces no package records.
        Ok(packages)
    }
}

/// Joins pip line continuations (a trailing backslash) into logical lines,
/// preserving the one-based physical line where each logical line starts.
fn logical_lines(content: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut start_line = 0usize;

    for (idx, physical) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = physical.trim_end();
        if current.is_empty() {
            start_line = line_no;
        }
        if let Some(stripped) = trimmed.strip_suffix('\\') {
            current.push_str(stripped);
            current.push(' ');
            continue;
        }

        if current.is_empty() {
            lines.push((start_line, trimmed.to_string()));
        } else {
            current.push_str(trimmed);
            lines.push((start_line, std::mem::take(&mut current)));
        }
    }

    if !current.is_empty() {
        lines.push((start_line, current));
    }

    lines
}

/// Removes a comment that starts outside a quoted string.
fn strip_comment(line: &str) -> String {
    let mut quote: Option<char> = None;
    for (idx, ch) in line.char_indices() {
        match (quote, ch) {
            (None, '\'' | '"') => quote = Some(ch),
            (Some(q), c) if c == q => quote = None,
            (None, '#') => return line[..idx].to_string(),
            _ => {}
        }
    }
    line.to_string()
}

/// Splits the requirement from the trailing `--hash=algorithm:value` option.
fn split_hash_option(line: &str) -> (&str, Option<String>) {
    if let Some((requirement, rest)) = line.split_once("--hash=") {
        let checksum = rest
            .split_whitespace()
            .next()
            .map(|value| value.trim_matches('"').to_string());
        (requirement, checksum)
    } else {
        (line, None)
    }
}

/// Parses `name[extras]==version` into its normalized name and version.
///
/// Returns `None` for unpinned or range-based requirements.
fn parse_pinned_requirement(requirement: &str) -> Option<(String, String)> {
    let requirement = requirement.trim();
    if requirement.is_empty() {
        return None;
    }

    let operator_idx = requirement.find(['=', '<', '>', '!', '~'])?;
    let name_part = requirement[..operator_idx].trim();
    let spec = requirement[operator_idx..].trim();

    if name_part.is_empty() {
        return None;
    }

    let name = name_part
        .split_once('[')
        .map(|(name, _)| name.trim())
        .unwrap_or(name_part);

    // Only exact pins are safe to match. A file may contain several
    // comma-separated constraints; accept the first exact pin.
    let version = spec.split(',').find_map(|part| {
        let part = part.trim();
        part.strip_prefix("===")
            .or_else(|| part.strip_prefix("=="))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    })?;

    let version = version.trim_matches(|c| c == '"' || c == '\'');
    if version.is_empty() {
        return None;
    }

    Some((name.to_string(), version.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pins_with_extras_markers_and_hashes() {
        let content = r#"
# production pins
Requests[socks]==2.30.0
urllib3==2.0.6 ; python_version >= "3.8"
Flask==2.3.2 \
    --hash=sha256:deadbeef
pyyaml==6.0.1 --hash=sha256:aaaa --hash=sha256:bbbb
unpinned>=1.0
range>=1.0,<2.0
-r other-requirements.txt
"#;

        let packages = RequirementsTxtParser::new()
            .parse(Path::new("requirements.txt"), content)
            .unwrap();
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["requests", "urllib3", "flask", "pyyaml"]);
        assert!(packages.iter().all(|p| p.ecosystem == Ecosystem::PyPi));
        assert!(packages.iter().all(|p| p.is_direct));
        assert_eq!(packages[0].version, "2.30.0");
        assert_eq!(packages[2].version, "2.3.2");
        assert_eq!(packages[2].checksum.as_deref(), Some("sha256:deadbeef"));
    }

    #[test]
    fn parses_equality_inside_constraint_lists() {
        let packages = RequirementsTxtParser::new()
            .parse(
                Path::new("requirements-dev.txt"),
                "django==4.2.12,!=4.2.13\n",
            )
            .unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "django");
        assert_eq!(packages[0].version, "4.2.12");
    }

    #[test]
    fn recognizes_requirements_variants_only() {
        let parser = RequirementsTxtParser::new();
        assert!(parser.can_parse(Path::new("requirements.txt")));
        assert!(parser.can_parse(Path::new("requirements-dev.txt")));
        assert!(parser.can_parse(Path::new("requirements/prod.txt")));
        assert!(!parser.can_parse(Path::new("package.json")));
        assert!(!parser.can_parse(Path::new("constraints.txt")));
    }

    #[test]
    fn ignores_urls_comments_and_options() {
        let content = r#"
--index-url https://example.com/simple
-e git+https://github.com/example/repo#egg=thing
https://example.com/pkg-1.0.tar.gz
# comment
   # indented comment
local-pkg==1.0.0  # trailing comment
"#;
        let packages = RequirementsTxtParser::new()
            .parse(Path::new("requirements.txt"), content)
            .unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "local-pkg");
    }
}
