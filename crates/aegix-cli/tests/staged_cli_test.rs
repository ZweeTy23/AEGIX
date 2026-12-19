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

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const AWS_SECRET: &str = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n";
const SQLI_SOURCE: &str =
    "def find(cursor, name):\n    cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n";

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aegix_staged_{name}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q"]);
    git(&dir, &["config", "user.name", "Aegix Test"]);
    git(&dir, &["config", "user.email", "test@example.invalid"]);
    dir
}

fn git(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git must be installed for staged scan tests");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_aegix(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(args)
        .output()
        .expect("aegix binary should run")
}

fn parse_results(output: &Output) -> Vec<serde_json::Value> {
    assert!(
        output.status.success(),
        "aegix failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sarif: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("scan output should be valid SARIF JSON");
    sarif["runs"][0]["results"]
        .as_array()
        .expect("SARIF results array")
        .clone()
}

fn result_uri(result: &serde_json::Value) -> String {
    result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn staged_scan_reports_only_staged_content() {
    let repo = temp_repo("only_staged");
    let repo_str = repo.to_str().unwrap();

    // A committed vulnerability must not be re-reported when only another change
    // is staged.
    fs::write(repo.join("committed.py"), SQLI_SOURCE).unwrap();
    git(&repo, &["add", "committed.py"]);
    git(&repo, &["commit", "-q", "-m", "initial"]);

    // Stage a secret and a SQL injection, plus an unstaged secret that must not
    // be read in --staged mode.
    fs::write(repo.join("staged.env"), AWS_SECRET).unwrap();
    fs::write(repo.join("staged.py"), SQLI_SOURCE).unwrap();
    git(&repo, &["add", "staged.env", "staged.py"]);
    fs::write(
        repo.join("unstaged.env"),
        "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz\n",
    )
    .unwrap();

    let output = run_aegix(&["scan", repo_str, "--staged", "--format", "json"]);
    let results = parse_results(&output);

    let rules: Vec<&str> = results
        .iter()
        .filter_map(|result| result["ruleId"].as_str())
        .collect();
    assert!(
        rules.contains(&"CG-SEC-AWS-001"),
        "staged AWS secret missing from results: {rules:?}"
    );
    assert!(
        rules.contains(&"CG-SQLI-001"),
        "staged SQL injection missing from results: {rules:?}"
    );

    let uris: Vec<String> = results.iter().map(result_uri).collect();
    assert!(
        uris.iter().all(|uri| !uri.contains("committed.py")),
        "unchanged committed file was scanned: {uris:?}"
    );
    assert!(
        uris.iter().all(|uri| !uri.contains("unstaged.env")),
        "unstaged file was scanned: {uris:?}"
    );
    assert!(
        uris.iter().any(|uri| uri.ends_with("staged.env")),
        "staged secret path missing: {uris:?}"
    );
    assert_eq!(
        results.len(),
        2,
        "expected exactly the staged secret and SQLi: {results:?}"
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn staged_scan_uses_git_index_not_working_tree() {
    let repo = temp_repo("index_not_tree");
    fs::write(repo.join("clean.env"), "nothing to see\n").unwrap();
    git(&repo, &["add", "clean.env"]);
    git(&repo, &["commit", "-q", "-m", "initial"]);

    // Stage a clean version, then write a secret only to the working tree.
    fs::write(repo.join("config.env"), "MODE=production\n").unwrap();
    git(&repo, &["add", "config.env"]);
    fs::write(repo.join("config.env"), AWS_SECRET).unwrap();

    let output = run_aegix(&[
        "scan",
        repo.to_str().unwrap(),
        "--staged",
        "--secrets-only",
        "--format",
        "json",
    ]);
    let results = parse_results(&output);
    assert!(
        results.is_empty(),
        "unstaged working-tree edit must not be reported: {results:?}"
    );

    // Staging the secret makes it visible.
    git(&repo, &["add", "config.env"]);
    let output = run_aegix(&[
        "scan",
        repo.to_str().unwrap(),
        "--staged",
        "--secrets-only",
        "--format",
        "json",
    ]);
    let results = parse_results(&output);
    assert_eq!(
        results.len(),
        1,
        "staged secret should be reported: {results:?}"
    );
    assert_eq!(results[0]["ruleId"], "CG-SEC-AWS-001");

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn staged_scan_handles_initial_commit_and_subdirectory_target() {
    let repo = temp_repo("subdir");
    let sub = repo.join("service");
    fs::create_dir_all(&sub).unwrap();

    fs::write(sub.join("staged.env"), AWS_SECRET).unwrap();
    fs::write(repo.join("elsewhere.env"), AWS_SECRET).unwrap();
    git(&repo, &["add", "service/staged.env", "elsewhere.env"]);

    // Unborn HEAD (initial commit) with a target inside the repository.
    let output = run_aegix(&[
        "scan",
        sub.to_str().unwrap(),
        "--staged",
        "--secrets-only",
        "--format",
        "json",
    ]);
    let results = parse_results(&output);
    assert_eq!(
        results.len(),
        1,
        "expected only the staged secret under the target: {results:?}"
    );
    assert_eq!(results[0]["ruleId"], "CG-SEC-AWS-001");
    let uri = result_uri(&results[0]);
    assert!(
        uri.contains("service") && uri.ends_with("staged.env"),
        "unexpected staged secret path: {uri}"
    );
    assert!(
        !uri.contains("elsewhere.env"),
        "staged file outside target was reported: {uri}"
    );

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn staged_scan_honors_exclusions_and_deletions() {
    let repo = temp_repo("exclude_delete");
    fs::write(repo.join("gone.env"), AWS_SECRET).unwrap();
    git(&repo, &["add", "gone.env"]);
    git(&repo, &["commit", "-q", "-m", "initial"]);

    fs::remove_file(repo.join("gone.env")).unwrap();
    fs::create_dir_all(repo.join("fixtures")).unwrap();
    fs::write(repo.join("fixtures/bad.env"), AWS_SECRET).unwrap();
    fs::write(repo.join("keep.env"), AWS_SECRET).unwrap();
    git(&repo, &["add", "-A"]);

    let output = run_aegix(&[
        "scan",
        repo.to_str().unwrap(),
        "--staged",
        "--secrets-only",
        "--exclude",
        "fixtures",
        "--format",
        "json",
    ]);
    let results = parse_results(&output);
    assert_eq!(
        results.len(),
        1,
        "only the non-excluded staged secret should be reported: {results:?}"
    );
    let uri = result_uri(&results[0]);
    assert!(uri.ends_with("keep.env"), "unexpected finding path: {uri}");

    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn staged_scan_rejects_container_only_mode() {
    let repo = temp_repo("container_only");
    let output = run_aegix(&[
        "scan",
        repo.to_str().unwrap(),
        "--staged",
        "--container-only",
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--staged") && stderr.contains("--container-only"),
        "unexpected error: {stderr}"
    );
    let _ = fs::remove_dir_all(&repo);
}

#[cfg(unix)]
#[test]
fn staged_scan_skips_symlink_entries() {
    use std::os::unix::fs::symlink;

    let repo = temp_repo("symlink");
    fs::write(repo.join("real.env"), AWS_SECRET).unwrap();
    symlink("real.env", repo.join("link.env")).unwrap();
    git(&repo, &["add", "link.env"]);

    let output = run_aegix(&[
        "scan",
        repo.to_str().unwrap(),
        "--staged",
        "--secrets-only",
        "--format",
        "json",
    ]);
    let results = parse_results(&output);
    assert!(
        results.is_empty(),
        "staged symlink entry must not be scanned: {results:?}"
    );

    let _ = fs::remove_dir_all(&repo);
}
