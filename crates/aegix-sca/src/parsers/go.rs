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
use crate::parsers::util::read_sibling_manifest;
use crate::traits::LockfileParser;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

/// Parses Go module manifests (`go.mod`).
///
/// `require` directives marked `// indirect` are transitive; the rest are
/// direct. Checksums and line hints are attached from a sibling `go.sum` when
/// present. `replace` directives are not resolved by this build.
#[derive(Debug, Default, Clone)]
pub struct GoModParser;

impl GoModParser {
    pub fn new() -> Self {
        Self
    }
}

/// Parses standalone `go.sum` files. Direct/transitive status cannot be known
/// without `go.mod`, so entries are conservatively marked transitive.
#[derive(Debug, Default, Clone)]
pub struct GoSumParser;

impl GoSumParser {
    pub fn new() -> Self {
        Self
    }
}

struct GoRequire {
    module: String,
    version: String,
    line: usize,
    indirect: bool,
}

struct GoSumRecord {
    module: String,
    version: String,
    checksum: String,
    line: usize,
}

fn strip_line_comment(line: &str) -> (&str, &str) {
    let mut quote: Option<char> = None;
    let mut chars = line.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        match (quote, ch) {
            (None, '"' | '`') => quote = Some(ch),
            (Some('"'), '\\') => {
                let _ = chars.next();
            }
            (Some(q), c) if c == q => quote = None,
            (None, '/') => {
                if let Some((_, '/')) = chars.peek() {
                    return (&line[..idx], &line[idx + 2..]);
                }
            }
            _ => {}
        }
    }
    (line, "")
}

fn split_go_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match (quote, ch) {
            (None, '"' | '`') => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                quote = Some(ch);
            }
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_indirect_comment(comment: &str) -> bool {
    comment.trim_start().starts_with("indirect")
}

fn parse_require_tokens(tokens: &[String], line: usize, indirect: bool) -> Option<GoRequire> {
    if tokens.len() < 2 {
        return None;
    }
    let module = tokens[0].trim();
    let version = tokens[1].trim();
    if module.is_empty() || version.is_empty() {
        return None;
    }
    Some(GoRequire {
        module: module.to_string(),
        version: version.to_string(),
        line,
        indirect,
    })
}

fn parse_go_mod(content: &str) -> Vec<GoRequire> {
    let mut requires = Vec::new();
    let mut in_require_block = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line = if idx == 0 {
            raw_line.trim_start_matches('\u{feff}')
        } else {
            raw_line
        };
        let (code, comment) = strip_line_comment(line);
        let code = code.trim();
        if in_require_block {
            if code.starts_with(')') {
                in_require_block = false;
                continue;
            }
            if code.is_empty() {
                continue;
            }
            let tokens = split_go_tokens(code);
            if let Some(req) = parse_require_tokens(&tokens, idx + 1, is_indirect_comment(comment))
            {
                requires.push(req);
            }
            continue;
        }
        let Some(rest) = code.strip_prefix("require") else {
            continue;
        };
        if !rest.is_empty()
            && !rest.starts_with(char::is_whitespace)
            && !rest.trim_start().starts_with('(')
        {
            continue;
        }
        let rest = rest.trim_start();
        if let Some(block) = rest.strip_prefix('(') {
            if block.trim().is_empty() || block.trim_start().starts_with(')') {
                in_require_block = !block.trim_end().ends_with(')');
            }
            continue;
        }
        let tokens = split_go_tokens(rest);
        if let Some(req) = parse_require_tokens(&tokens, idx + 1, is_indirect_comment(comment)) {
            requires.push(req);
        }
    }

    requires
}

fn unescape_go_module_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars();
    while let Some(ch) = chars.next() {
        if ch == '!' {
            if let Some(next) = chars.next() {
                out.push(next.to_ascii_uppercase());
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_go_sum_records(content: &str) -> Vec<GoSumRecord> {
    let mut records = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = if idx == 0 {
            raw_line.trim_start_matches('\u{feff}')
        } else {
            raw_line
        };
        let mut parts = line.split_whitespace();
        let Some(module) = parts.next() else {
            continue;
        };
        let Some(version) = parts.next() else {
            continue;
        };
        let Some(checksum) = parts.next() else {
            continue;
        };
        if version.ends_with("/go.mod") {
            continue;
        }
        let module = unescape_go_module_path(module);
        if !seen.insert((module.clone(), version.to_string())) {
            continue;
        }
        records.push(GoSumRecord {
            module,
            version: version.to_string(),
            checksum: checksum.to_string(),
            line: idx + 1,
        });
    }
    records
}

impl LockfileParser for GoModParser {
    fn can_parse(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|f| f.to_str())
            .map(|name| name == "go.mod")
            .unwrap_or(false)
    }

    fn parse(&self, path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let mut checksums: BTreeMap<(String, String), String> = BTreeMap::new();
        if let Some(sum_content) = read_sibling_manifest(path, "go.sum") {
            for record in parse_go_sum_records(&sum_content) {
                checksums.insert((record.module, record.version), record.checksum);
            }
        }

        let mut packages = Vec::new();
        let mut seen = HashSet::new();
        for req in parse_go_mod(content) {
            let module = unescape_go_module_path(&req.module);
            if !seen.insert((module.clone(), req.version.clone())) {
                continue;
            }
            let checksum = checksums
                .get(&(module.clone(), req.version.clone()))
                .cloned();
            let pkg = Package::new(module, req.version, Ecosystem::Go, checksum, !req.indirect)
                .with_line(req.line);
            packages.push(pkg);
        }
        Ok(packages)
    }
}

impl LockfileParser for GoSumParser {
    fn can_parse(&self, path: &Path) -> bool {
        path.file_name()
            .and_then(|f| f.to_str())
            .map(|name| name == "go.sum")
            .unwrap_or(false)
    }

    fn parse(&self, _path: &Path, content: &str) -> Result<Vec<Package>, ScaError> {
        let packages = parse_go_sum_records(content)
            .into_iter()
            .map(|record| {
                Package::new(
                    record.module,
                    record.version,
                    Ecosystem::Go,
                    Some(record.checksum),
                    false,
                )
                .with_line(record.line)
            })
            .collect();
        Ok(packages)
    }
}
