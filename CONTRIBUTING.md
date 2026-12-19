# Contributing to Aegix

Thank you for your interest in contributing to **Aegix**! Aegix is an open-source, pure-Rust vulnerability intelligence, posture auditing, and remediation platform licensed under the [Apache License 2.0](LICENSE).

Whether you are reporting a parser bug, closing a security hardening task, adding a new detection rule, improving documentation, or proposing an engine enhancement, **every meaningful contribution is welcome** — you do not need to restrict yourself to `good first issue` tickets.

---

## Table of Contents

1. [Ways to Contribute](#1-ways-to-contribute)
2. [Local Development Setup](#2-local-development-setup)
3. [Repository Architecture Map](#3-repository-architecture-map)
4. [Adding Detection Rules & Paired Fixtures](#4-adding-detection-rules--paired-fixtures)
5. [Engineering, Safety & Clean-Room Standards](#5-engineering-safety--clean-room-standards)
6. [Commit Hygiene & Developer Certificate of Origin (DCO)](#6-commit-hygiene--developer-certificate-of-origin-dco)
7. [Pull Request & Review Process](#7-pull-request--review-process)
8. [Reporting Security Vulnerabilities](#8-reporting-security-vulnerabilities)

---

## 1. Ways to Contribute

You can contribute at any depth that matches your time and background:

- **Bug Fixes & False-Positive Reduction:** Reproduce parser edge cases, fix misattributed line/column coordinates, or tighten noisy detection patterns.
- **Security Hardening & Reliability ([TODO.md](TODO.md)):** Tackle high-impact robustness items — bounded readers, SSRF/path confinement, cryptographic signature checks, or `cargo-fuzz` targets.
- **Detection Rules & Ecosystem Coverage:** Add new rules for SAST, Secrets, Kubernetes/Terraform IaC, Cloud IAM, CI/CD pipelines, OpenAPI contracts, or mobile manifests.
- **Core Engine & Tooling Enhancements:** Improve taint analysis, OSV/GHSA advisory sync, attack-path correlation, Tri-Factor scoring (`CVSS × EPSS × Reachability`), AST remediation synthesizers, or MCP tools.
- **Benchmarks & Test Fixtures:** Add minimal known-bad (True Positive) and known-good (True Negative) fixtures or benchmark results (Precision, Recall, FPR, Latency, RSS).
- **Documentation & Starter Issues:** Improve examples, clarify CLI flags, triage issues, or pick up `good first issue` tickets if you want a scoped first PR.

> [!TIP]
> Planning a large architectural change or multi-crate refactor? Open an issue or draft PR early so maintainers can align on design before you invest heavy implementation effort.

---

## 2. Local Development Setup

### Prerequisites
- **Rust Toolchain:** Rust `1.85+` (`rustup update stable`) with `clippy` and `rustfmt` components:
  ```bash
  rustup component add clippy rustfmt
  ```
- **Git:** Standard CLI with commit sign-off configured or `--signoff` (`-s`) enabled.
- **Optional:** `jq` for inspecting SARIF/JSON outputs. No Python, JVM, or Node.js runtime is required to build or run Aegix itself.

### Clone & Build
```bash
git clone https://github.com/<your-username>/AEGIX.git aegix
cd aegix

# Run the full workspace test suite
cargo test --workspace

# Build the release binary
cargo build --release -p aegix-cli

# Verify by running Aegix on a test fixture and on itself
./target/release/aegix scan tests/fixtures/vulnerable-app
./target/release/aegix scan .
```

---

## 3. Repository Architecture Map

Aegix is structured as a modular Cargo workspace under `crates/`:

| Crate | CLI / Domain | Primary Responsibility |
| :--- | :--- | :--- |
| `crates/aegix-core` | Core Bus | Unified finding types, OASIS SARIF v2.1.0, OCSF v1.3.0, SHA-256 fingerprints, baselines & suppressions |
| `crates/aegix-cli` | `aegix` | Clap CLI binary, config wiring (Figment), command dispatch |
| `crates/aegix-proc` | Internal | Bounded subprocess supervisor and environment isolation |
| `crates/aegix-sast` | `aegix scan` | Linear-time DFA regex SAST scanner and workspace walker |
| `crates/aegix-sca` | `aegix audit` | Cargo/npm lockfile parsing, CycloneDX/SPDX SBOM, advisory lookup |
| `crates/aegix-secret` | `aegix scan` | Multi-provider credential patterns, Shannon entropy, masking |
| `crates/aegix-container` | `aegix audit` | Dockerfile linting and OCI/tar inspection |
| `crates/aegix-net` | `aegix recon` | Scope Gate HMAC enforcement, DNS IP pinning, async TCP & banner recon |
| `crates/aegix-dast` | `aegix dast` | Redirect-validated HTTP checks, header/reflection probes |
| `crates/aegix-api` | `aegix api` | OpenAPI 3.0/3.1 & Swagger 2.0 auditing and contract fuzzing |
| `crates/aegix-cloud` | `aegix cloud` | AWS / GCP / Azure IAM and cloud posture rules (CSPM/CIEM) |
| `crates/aegix-iac` | `aegix iac` | Terraform HCL, Kubernetes, and Helm static security rules |
| `crates/aegix-pipeline` | `aegix pipeline` | GitHub Actions, GitLab CI, and SLSA/DSSE provenance verification |
| `crates/aegix-mobile` | `aegix mobile` | Android APK/AXML and iOS IPA/plist/entitlements checks |
| `crates/aegix-threat` | `aegix threat` | STRIDE profiling and MITRE ATT&CK matrix / Navigator export |
| `crates/aegix-mcp` | `aegix mcp` | JSON-RPC 2.0 stdio Model Context Protocol server (`aegix_*` tools) |
| `crates/aegix-graph` | `aegix trace` | Attack-path correlation graph, choke points, Mermaid/SARIF CodeFlow |
| `crates/aegix-risk` | `aegix risk` | Rust reachability analysis and $\text{CVSS} \times \text{EPSS} \times \text{Reachability}$ gate |
| `crates/aegix-fix` | `aegix fix` | Pure-Rust AST state machines, taint analysis, diffs & unit test synthesis |
| `crates/aegix-ui` | `aegix report` | Executive terminal posture scorecard, HTML & JSON reporting |
| `crates/aegix-dist` | `aegix dist`, `update` | Release manifest, deterministic `.tar.gz` packager, atomic self-updater |

Integration fixtures live under `tests/fixtures/` (one directory per domain) and CLI end-to-end tests live in `crates/aegix-cli/tests/`.

---

## 4. Adding Detection Rules & Paired Fixtures

Every new security rule or detection bug fix **must** ship with paired deterministic test cases:

1. **Known-Bad (True Positive):** Minimal, non-weaponized fixture snippet confirming the rule triggers accurately with the expected rule ID, severity, confidence, and source coordinates.
2. **Known-Good (True Negative):** Realistic safe snippet verifying the pattern does not fire on sanitized or secure code.
3. **Rule Documentation & Coordinates:** Keep descriptions concise, actionable, and mapped cleanly to CWE / ATT&CK identifiers where applicable.

For a step-by-step walkthrough, see [docs/RULES.md](docs/RULES.md).

Never commit live credentials, active exploit payloads, or weaponized shellcode — use synthetic tokens (e.g., clearly marked test fixtures under `tests/fixtures/`).

---

## 5. Engineering, Safety & Clean-Room Standards

All contributions must satisfy these core invariants:

1. **Zero `unsafe` Rust:** Workspace crates enforce `#![deny(unsafe_code)]`. Do not introduce `unsafe` blocks or FFI dependencies requiring C toolchains unless explicitly approved through an architectural issue.
2. **Clean-Room & License Compatibility (Apache 2.0):**
   - Never copy source code from GPLv2, GPLv3, AGPLv3, or SSPL repositories into Aegix.
   - Never statically link or vendor copyleft crates into Aegix binaries.
   - External tools with incompatible licenses may only run via isolated subprocess adapters (`crates/aegix-proc`) with scrubbed environments and strict scope enforcement.
3. **Bounded Resource Handling:** Untrusted inputs (archives, YAML/JSON specs, SARIF files, HTTP responses) must enforce explicit allocation, recursion, and byte limits to prevent OOM or ReDoS hangs.
4. **Ethical Research Boundary:** All code must comply with [LEGAL_SAFE_HARBOR.md](LEGAL_SAFE_HARBOR.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).

---

## 6. Commit Hygiene & Developer Certificate of Origin (DCO)

### Developer Certificate of Origin (DCO v1.1)
Aegix uses the **Linux Foundation DCO v1.1** instead of a Contributor License Agreement (CLA). By signing off a commit, you certify that you authored the work or have the right to submit it under the [Apache License 2.0](LICENSE).

Sign off every commit with `-s`:
```bash
git commit -s -m "feat(iac): detect unencrypted EBS volumes in Terraform"
```

This appends:
```text
Signed-off-by: Your Name <your.email@example.com>
```

> If you forgot `-s` on a local commit before pushing, fix it with `git commit --amend --no-edit -s` (or `git rebase --signoff main` for multiple commits). Unsigned commits fail CI automatically.

### Conventional Commits
Use clear [Conventional Commits](https://www.conventionalcommits.org/) prefixes with an optional crate scope:
- `feat(<scope>):` New rule, scanner feature, CLI flag, or engine capability
- `fix(<scope>):` Bug fix, false-positive reduction, or parser fix
- `security(<scope>):` Security hardening or vulnerability remediation
- `docs(<scope>):` Documentation, guides, or example updates
- `test(<scope>):` Adding tests, fuzzers, or paired fixtures
- `refactor(<scope>):` Structural cleanup with no behavior change
- `chore(<scope>):` CI workflows, build scripts, or dependency maintenance

---

## 7. Pull Request & Review Process

### Verification Before Opening a PR
Run the exact checks enforced by [`.github/workflows/dco_and_lint.yml`](.github/workflows/dco_and_lint.yml):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p aegix-cli
./target/release/aegix scan . --format terminal
```

### Submitting Your PR
1. Keep PRs focused on a single concern — smaller, well-tested diffs are reviewed and merged much faster.
2. Fill out [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) clearly, linking any related issue and showing how you tested the change.
3. If using AI coding assistance, you remain fully responsible for correctness, license cleanliness, security implications, and verifying every test passes locally before requesting review.
4. Respond to review feedback with clean follow-up commits or squashed/rebased DCO-signed commits.

---

## 8. Reporting Security Vulnerabilities

**Please do NOT report security vulnerabilities in Aegix through public GitHub issues or pull requests.**

Follow the private disclosure process in [SECURITY.md](SECURITY.md) via [GitHub Security Advisories](https://github.com/yusufjohn-shaik/AEGIX/security/advisories). Public issue templates under `.github/ISSUE_TEMPLATE/` are reserved for non-sensitive bugs, feature proposals, and tool integrations.
