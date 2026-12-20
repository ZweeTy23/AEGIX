<div align="center">

# 🛡️ Aegix
### High-Performance Vulnerability Intelligence & Autonomous Security Platform

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](LICENSE)
[![Rust Version](https://img.shields.io/badge/Rust-1.85%2B-orange.svg?style=flat-square&logo=rust)](https://www.rust-lang.org)
[![CI Status](https://img.shields.io/github/actions/workflow/status/yusufjohn-shaik/AEGIX/dco_and_lint.yml?branch=main&label=CI%20Quality%20Gate&style=flat-square)](https://github.com/yusufjohn-shaik/AEGIX/actions)
[![SARIF Standard](https://img.shields.io/badge/Standard-OASIS%20SARIF%20v2.1.0-orange.svg?style=flat-square)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![AI Agent Protocol](https://img.shields.io/badge/AI%20Protocol-Model%20Context%20Protocol%20(MCP)-8A2BE2.svg?style=flat-square)](https://modelcontextprotocol.io)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](CONTRIBUTING.md)
[![DCO](https://img.shields.io/badge/DCO-Signed--off--by-green.svg?style=flat-square)](CONTRIBUTING.md)
[![Sponsor](https://img.shields.io/badge/Sponsor-Aegix-ea4aaa.svg?style=flat-square)](https://github.com/sponsors/yusufjohn-shaik)

<p align="center">
  <b>100% Pure Native Rust • Zero Runtime Dependencies • Linear-Time DFA Scanning • OASIS SARIF v2.1.0 Engine</b>
</p>

[Quickstart](#-quickstart) •
[Working Workflows](#-live-working-workflows) •
[Capability Matrix](#-capability-status-matrix) •
[Architecture](#-system-architecture) •
[What Aegix Is / Is Not](WHAT_AEGIX_IS.md) •
[Threat Model](SECURITY_MODEL.md) •
[Contributing](CONTRIBUTING.md)

<br/>

<p align="center">
  <img src="assets/demo.gif" alt="Aegix Terminal Demo — Instant SAST, Secret Detection, and OASIS SARIF v2.1.0 Output" width="880" />
</p>

</div>

---

## 📊 Capability Status Matrix

All **21 core modules** (`aegix-core` through `aegix-dist`) are implemented in the Rust workspace and wired into the `aegix` CLI and MCP server. “Implemented” means the module is wired and tested; the supported scope and the coverage gaps are listed in [What Aegix Is and Is Not](WHAT_AEGIX_IS.md).

> [!IMPORTANT]
> **Security Hardening Status:** The Critical self-audit findings (`C1–C4`), High-severity findings (`H5–H11`), and the systemic P1 trust-hardening pass are closed. The proof gate is complete: paired rule fixtures, parser fuzz smoke targets, `cargo-audit` / `cargo-deny` CI, a dogfood scan, and a December 2026 self-audit. Signed release artifacts are published for Linux and macOS. `v1.2.0` is the current release and adds native Windows x86_64 support (Job Object process isolation, reparse-point-safe filesystem checks, deferred self-update, and `install.ps1`), while retaining the `v1.1.1` post-release hardening. Windows binaries are unsigned unless Authenticode signing secrets are configured. Progress is tracked in [TODO.md](TODO.md); open risks are listed in the [self-audit](SECURITY_AUDIT.md).

| Capability | Module | Status | Deliverables & Interfaces |
| :--- | :--- | :---: | :--- |
| **Legal & Safe Harbor** | Module 01 | **IMPLEMENTED ✅** | Apache 2.0, Statutory Safe Harbor, DCO Gate, OpenSSF Scorecard workflow |
| **CLI & Process Supervisor** | Module 02 | **IMPLEMENTED ✅** | `aegix-cli` / `aegix-proc`, process group supervision, 10 MB buffer bounds, Figment config |
| **Universal Security Bus** | Module 03 | **IMPLEMENTED ✅** | `aegix-core`, OASIS SARIF v2.1.0, OCSF v1.3.0, SHA-256 fingerprints, baselines & inline suppressions |
| **In-Process SAST Engine** | Module 04 | **IMPLEMENTED ✅** | `aegix-sast`, linear $O(n)$ DFA regex scanner (SQLi, CMDi, Secrets, Path, Crypto), parallel walker |
| **SCA & Supply Chain** | Module 05 | **IMPLEMENTED ✅** | `aegix-sca`, Cargo/npm/Poetry/uv/Pipfile.lock/Go module lockfile parsing, CycloneDX v1.5 & SPDX v2.3 SBOM, embedded advisory engine, opt-in OSV.dev sync with offline cache, signed versioned advisory bundles (`aegix db`) |
| **Secret Detection Engine** | Module 06 | **IMPLEMENTED ✅** | `aegix-secret`, Shannon entropy analysis, multi-provider credential rules (AWS, GitHub, Stripe, OpenAI, Slack, Keys), surgical masking |
| **Container & OCI Security** | Module 07 | **IMPLEMENTED ✅** | `aegix-container`, static Dockerfile linter (8 rules), OCI/tar package & config analysis |
| **Network Recon & Scope Gate** | Module 08 | **IMPLEMENTED ✅** | `aegix-net`, HMAC Proof-of-Authorization, fail-closed DNS `PinnedTarget`, per-port scope validation, async TCP scanner, banner grabber, Nmap adapter |
| **DAST & Dynamic Security** | Module 09 | **IMPLEMENTED ✅** | `aegix-dast`, IP-pinned redirect validation, SPA soft-404 detection, security headers, reflection checks, sandboxed Nuclei runner |
| **API Security & Spec Fuzzing** | Module 10 | **IMPLEMENTED ✅** | `aegix-api`, OpenAPI 3.0/3.1 & Swagger 2.0 auditing, confined `$ref` resolution, boundary fuzzing, Schemathesis adapter |
| **Cloud Security (CSPM/CIEM)** | Module 11 | **IMPLEMENTED ✅** | `aegix-cloud`, AWS / GCP / Azure IAM entitlement and storage/network posture auditing (`aegix cloud`) |
| **IaC Security** | Module 12 | **IMPLEMENTED ✅** | `aegix-iac`, Terraform HCL, Kubernetes YAML/JSON, and Helm static security rules (`aegix iac`) |
| **CI/CD Pipeline & SLSA** | Module 13 | **IMPLEMENTED ✅** | `aegix-pipeline`, GitHub Actions & GitLab CI workflow audit, DSSE/Ed25519 & ECDSA signature verification, trusted keyring & SLSA check |
| **Mobile Application Security** | Module 14 | **IMPLEMENTED ✅** | `aegix-mobile`, Android APK/AXML & iOS IPA/plist/entitlements auditor with bounded allocations (`aegix mobile`) |
| **Threat Modeling & ATT&CK** | Module 15 | **IMPLEMENTED ✅** | `aegix-threat`, STRIDE classification, MITRE ATT&CK Enterprise/Cloud/Mobile/Container mapping & Navigator export (`aegix threat`) |
| **MCP AI Agent Server** | Module 16 | **IMPLEMENTED ✅** | `aegix-mcp`, JSON-RPC 2.0 stdio Model Context Protocol server exposing 14 `aegix_*` tools, workspace-confined paths, read-only by default |
| **Attack Path Graph** | Module 17 | **IMPLEMENTED ✅** | `aegix-graph`, evidence-grounded directed graph correlating entrypoints to impacts from SARIF code flows, shared locations/endpoints, and explicit asset references; unverified edges pruned (`aegix trace`, Mermaid/SARIF/JSON) |
| **Tri-Factor Risk Prioritizer** | Module 18 | **IMPLEMENTED ✅** | `aegix-risk`, Cargo dependency graph & Rust call-graph reachability, $\text{CVSS} \times \text{EPSS} \times \text{Reachability}$ (`aegix risk`) |
| **AST Auto-Remediation** | Module 19 | **IMPLEMENTED ✅** | `aegix-fix`, pure-Rust multi-language AST state machines (Python/JS/Go/Rust), fail-closed argv/parameterized rewrites, unified diffs & eradication tests (`aegix fix`) |
| **Terminal UI & Exec Reports** | Module 20 | **IMPLEMENTED ✅** | `aegix-ui`, terminal posture dashboard, severity scorecards, escaped standalone HTML & JSON reports (`aegix report`) |
| **Release & Multi-Arch Dist** | Module 21 | **IMPLEMENTED ✅** | `aegix-dist`, deterministic `ustar` `.tar.gz` packager, SHA-256/512 manifests, Homebrew/DEB/RPM/OCI templates & atomic self-updater (`aegix dist`, `aegix update`) |

---

## 🌟 Engineering Design Principles

Aegix is a vulnerability intelligence and autonomous remediation platform written in pure, safe Rust:

1. **Zero Runtime Dependencies:** No Python, JVM, or Node.js runtime required. Compiles to a single self-contained binary.
2. **Linear-Time DFA Matching:** Uses non-backtracking regular expression automata (`regex` crate) with explicit DFA size limits to avoid ReDoS worst-case behavior.
3. **Fail-Closed Scope Gate:** Network and dynamic scanning engines strictly require pre-flight cryptographic Proof-of-Authorization (`.security-scope.yaml`) and enforce atomic IP pinning on every redirect hop to defeat DNS rebinding TOCTOU attacks.
4. **Universal SARIF v2.1.0 Data Bus:** Emits standard OASIS SARIF telemetry with deterministic SHA-256 partial fingerprints (`logicalLocationTokenHash/v2`) to prevent duplicate alerts across commits and CI runs. Fingerprints are always recomputed from local fields, so an imported SARIF file cannot forge a baseline match.
5. **AI Agent Native:** Built to expose tools to modern AI coding assistants via the Model Context Protocol (MCP).

---

## 🏛️ System Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                          AEGIX CLI & TUI INTERFACE                     │
│  aegix [scan | audit | cloud | iac | pipeline | mobile | threat | ...] │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│             INTELLIGENCE ENGINE & ATTACK SURFACE DISCOVERY             │
│   - Application Architecture & Endpoint Detector                       │
│   - Semantic Taint Analyzer (Sources ➔ Sanitizers ➔ Sinks)            │
│   - Modern API & Dynamic Security Validator                            │
│   - Universal SARIF v2.1.0 & OCSF Security Bus                         │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│            CORRELATION ENGINE & ATTACK PATH GRAPH (DAG)                │
│   - In-Memory Graph Engine (Code ➔ Cloud ➔ Network ➔ Identity)        │
│   - Reachability Checker (Call Graph Call-Path Verifier)               │
│   - Tri-Factor Prioritizer: CVSS × EPSS (Threat Intel) × Reachability  │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Prioritized, Verified Exploit Paths
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│         AUTONOMOUS REMEDIATION & MODEL CONTEXT PROTOCOL (MCP)          │
│   - Pure-Rust AST Patch Engine (Multi-language surgical fixes)         │
│   - Regression Test Synthesizer (Auto-generates unit tests)            │
│   - MCP Protocol Server (Bi-directional AI Pair Programmer Skill)      │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 📦 Installation

### One-line install (Linux and macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh | sh
```

The installer downloads the release archive for your platform, verifies its
SHA-256 checksum, and verifies the keyless Cosign signature when `cosign` is
installed. Set `AEGIX_VERSION` to pin a release or `AEGIX_INSTALL_DIR` to change
the destination.

### PowerShell install (Windows x86_64)

```powershell
irm https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.ps1 | iex
```

The Windows installer downloads the `x86_64-pc-windows-msvc` release archive,
verifies it against `SHA256SUMS.txt`, and verifies the keyless Cosign signature
when `cosign` is on `PATH` (set `AEGIX_NO_VERIFY=1` to skip that optional
signature check). It installs `aegix.exe` to
`%LOCALAPPDATA%\Programs\aegix\bin` by default; set `AEGIX_VERSION` to pin a
release or `AEGIX_INSTALL_DIR` to change the destination. Add that directory to
`PATH` if it is not already there. Windows 10 1803+ or Windows Server 2019+ is
required for the built-in `tar.exe` used to unpack the archive. For offline or
air-gapped installs, set `AEGIX_LOCAL_ARCHIVE` and `AEGIX_LOCAL_SUMS` to a
local archive and its checksum file.

Windows binaries are unsigned by default because no Authenticode certificate
is provisioned. Checksums, Cosign signatures and GitHub build provenance attest
the release artifact's origin, not a Windows publisher certificate. To enable
optional Authenticode signing, configure repository secrets
`WINDOWS_PFX_BASE64` (base64-encoded PFX) and `WINDOWS_PFX_PASSWORD`; the
release workflow then signs `aegix.exe` with the Windows SDK `signtool.exe`
and a DigiCert timestamp before packaging. On Windows,
`aegix update` stages the verified replacement and schedules a hidden helper
that swaps it in after the running process exits, smoke-tests the new binary,
and rolls back on failure; the result is logged beside the executable. You can
also upgrade by re-running the installer or replacing the binary while Aegix is
not running.

### Container image

```bash
docker run --rm -v "$PWD:/work" -w /work ghcr.io/yusufjohn-shaik/aegix:latest scan .
```

The image is distroless, runs as `nonroot`, and contains only the static
`aegix` binary. Because it runs as UID 65532, the mounted workspace must be
readable by that user; on SELinux hosts add `:z` to the mount, for example
`-v "$PWD:/work:ro,z"`.

### Initialize a repository

Run this once in the repository you want to scan:

```bash
cd your-repo
aegix init
aegix scan .
```

`aegix init` creates `aegix.yaml`, an empty `.aegix-baseline.json`, a GitHub
Actions workflow, and a `.gitignore` entry for `aegix.sarif`. It refuses to
overwrite existing generated files unless you pass `--force`, and it will not
write through symlinks. Commit the generated files.

The generated configuration is loaded automatically, and an explicit
`--config` file must exist and parse. The fields that change runtime behavior:

```yaml
general:
  workspace_dir: "."
  log_level: "info"
process:
  timeout_seconds: 120         # supervised nuclei/nmap/Schemathesis wall clock
  max_output_bytes: 10485760   # captured stdout/stderr ceiling for those tools
reporting:
  sarif_enabled: true          # false makes `--format sarif` fail loudly
  output_file: null            # default file for JSON/SARIF/CycloneDX/SPDX
```

`--output FILE` overrides `reporting.output_file`. Output files are written
only for machine-readable formats; passing `--output` with the terminal format
is an error. Internal Cargo metadata parsing keeps its own fixed memory ceiling
rather than inheriting `process.max_output_bytes`.

After reviewing existing findings, record them so CI only fails on new ones:

```bash
aegix scan . --save-baseline .aegix-baseline.json
```

### Pre-commit staged scan

`aegix scan --staged` inspects only the blobs staged in the git index, reading
their content from the git object database instead of the working tree. Use it
as a pre-commit hook to check what is actually about to be committed without
scanning the whole repository:

```bash
aegix scan . --staged --secrets-only
```

`--staged` works with the SAST and secret engines (the container engine is not
run in this mode; combining it with `--container-only` is rejected). Deleted
files are skipped, symlink and submodule entries are not scanned, and `--exclude`
applies as in a normal scan. `git` must be available on `PATH`.

### Verify a release

Every release ships `SHA256SUMS.txt`, a CycloneDX SBOM, and Cosign signatures.
With the GitHub CLI and Cosign installed:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify aegix-x86_64-unknown-linux-musl.tar.gz \
  --repo yusufjohn-shaik/AEGIX
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp \
    'https://github.com/yusufjohn-shaik/AEGIX/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS.txt
```

Build reproducibility is checked in CI; the commands are in
[REPRODUCIBLE_BUILDS.md](REPRODUCIBLE_BUILDS.md).

### Performance

A reproducible local benchmark is in [BENCHMARK.md](BENCHMARK.md). On a Ryzen 7
7840HS, the vulnerable fixture app scans in about 8 ms at about 9 MiB peak RSS,
and the dogfood scan of Aegix itself runs in about 45 ms at about 10 MiB.

## 🚀 Quickstart

### 1. Build from Source (Pure Rust)

```bash
git clone https://github.com/yusufjohn-shaik/AEGIX.git aegix
cd aegix
cargo build --release
```

### 2. Run the SAST Scanner on the Demo Fixture

Aegix includes a test fixture application so you can test vulnerability discovery immediately:

```bash
./target/release/aegix scan tests/fixtures/vulnerable-app
```

**Terminal Output:**
```text
🛡️  Aegix Scanner v1.2.0
Target: tests/fixtures/vulnerable-app
--------------------------------------------------------------------------------
Found 6 security alert(s):

🔴 ERROR [CG-SQLI-001] tests/fixtures/vulnerable-app/app.py:9:14
   └── Potential SQL injection via raw string interpolation or concatenation. Use parameterized queries or prepared statements.
   └── Confidence: High
   └── Fingerprint: a1b979305fb2d924
🟡 WARN  [CG-CRYP-001] tests/fixtures/vulnerable-app/app.py:17:12
   └── Broken or cryptographically weak hashing algorithm (MD5/SHA1) detected. Upgrade to SHA-256, SHA-3, or BLAKE3.
   └── Confidence: Medium
   └── Fingerprint: a0edd349a0c2c693
🔴 ERROR [CG-SECR-001] tests/fixtures/vulnerable-app/config.py:5:22
   └── Hardcoded cryptographic secret or API token detected in source code. Store secrets in environment variables or a secret vault.
   └── Confidence: High
   └── Fingerprint: 2a78d5ec91795e5c
🔴 ERROR [CG-CMDI-001] tests/fixtures/vulnerable-app/handler.js:9:5
   └── Potential OS command injection via unescaped string in command invocation. Avoid executing raw shell commands with user inputs.
   └── Confidence: High
   └── Fingerprint: 693031b444463c91
🟡 WARN  [CG-PATH-001] tests/fixtures/vulnerable-app/handler.js:21:34
   └── Potential directory traversal via unvalidated relative path sequence. Sanitize and canonicalize file paths.
   └── Confidence: Medium
   └── Fingerprint: d7792d492f7d76a3
🔴 ERROR [CG-SEC-AWS-001] tests/fixtures/vulnerable-app/config.py:5:22
   └── Exposed AWS credential detected (AKIA**************LE) with Shannon entropy 3.68
   └── Confidence: High
   └── Fingerprint: 5012f62543b574f6
--------------------------------------------------------------------------------
```

### 3. Export OASIS SARIF v2.1.0 Telemetry

Generate standard SARIF telemetry compatible with GitHub Code Scanning, DefectDojo, and VS Code SARIF viewers:

```bash
./target/release/aegix scan tests/fixtures/vulnerable-app --format sarif | jq .
```

### 4. Run Network Reconnaissance with Scope Gate Enforcement

Aegix includes an asynchronous network reconnaissance engine with mandatory Scope Gate enforcement (`.security-scope.yaml`), DNS TOCTOU protection, and bogon/metadata address blacklists. External Nuclei and Schemathesis runs are confined behind a loopback scope proxy, so their own DNS lookups cannot escape the gate:

```bash
./target/release/aegix recon 127.0.0.1 --scope tests/fixtures/network-scope/.security-scope.yaml --scope-key fixture-secret-key-2026 --ports 80,443,8080
```

The HMAC signature is mandatory and covers the engagement metadata, CIDRs, domains, and `authorized_ports`. Sign or verify a scope with:

```bash
aegix scope sign --scope .security-scope.yaml --key "$AEGIX_SCOPE_KEY" --write
aegix scope verify --scope .security-scope.yaml --key "$AEGIX_SCOPE_KEY"
```

For loopback-only development, an explicit escape hatch exists. It authorizes only `127.0.0.0/8`, `::1`, and `localhost`, and cannot scan a remote target:

```bash
aegix dast http://127.0.0.1:8080 --allow-localhost-unverified
```

### 5. Run Dynamic Application Security Testing (DAST)

Audit active web applications and APIs for security misconfigurations, sensitive endpoint exposures, and injection reflections with atomic IP-pinned redirect protection:

```bash
./target/release/aegix dast http://127.0.0.1:8080 --scope tests/fixtures/network-scope/.security-scope.yaml --scope-key fixture-secret-key-2026
```

### 6. Connect an AI Coding Agent over MCP

Aegix exposes its engines as 14 MCP tools over stdio. Tool paths are confined to the workspace root, and the server is **read-only by default**:

```bash
# Read-only: scans work, but aegix_fix cannot write patches
aegix mcp --workspace /path/to/project

# Opt in to remediation writes (aegix_fix auto_apply)
aegix mcp --workspace /path/to/project --allow-write
```

Every path argument is canonicalized and checked against the workspace root. Absolute paths outside it, `../` traversal, and symlinks that resolve outside are rejected. This prevents an AI agent — or a prompt injection — from scanning `/root/.ssh` or rewriting system files.

Example Claude Desktop / Cursor configuration:

```json
{
  "mcpServers": {
    "aegix": {
      "command": "/absolute/path/to/aegix",
      "args": ["mcp", "--workspace", "/absolute/path/to/project"]
    }
  }
}
```

---

## 🎬 Live Working Workflows

Beyond the top-level quickstart demo ([`assets/demo.gif`](assets/demo.gif)), each recording below captures real executions against repository test fixtures:

### 1. Supply-Chain Lockfile Audit (SCA) & Executive Security Report

Parses Cargo, npm, Poetry, uv, Pipfile.lock, and Go module lockfiles plus pip `requirements*.txt` (`RUSTSEC` / `GHSA`), separates direct vs. transitive reachability, attaches lockfile line hints to terminal/SARIF/risk output, scores with CVSS × EPSS, and compiles an executive OWASP / CIS / MITRE compliance scorecard:

```bash
./target/release/aegix audit tests/fixtures/vulnerable-supply-chain
./target/release/aegix report tests/fixtures/vulnerable-app

# Opt-in live OSV.dev sync; sends package names/versions to OSV. Cache entries
# are reused for 24h; stale entries remain a warned offline fallback.
./target/release/aegix audit . --osv
./target/release/aegix audit . --osv --osv-offline --osv-cache ~/.aegix/osv-cache.json
```

Signed, versioned advisory bundles can be verified and installed without rebuilding Aegix. `aegix audit` uses the verified installed bundle when present and falls back to the embedded catalog:

```bash
./target/release/aegix db verify --bundle advisories-v2.dsse.json
./target/release/aegix db update --bundle advisories-v2.dsse.json   # offline import
./target/release/aegix db update --url https://mirror.example/advisories-v2.dsse.json
./target/release/aegix db status
```

<p align="center">
  <img src="assets/working-sca-report.gif" alt="Aegix Working Workflow 1 — Supply Chain SCA Audit and Executive Posture Scorecard" width="860" />
</p>

### 2. Multi-Cloud CSPM, CI/CD SLSA Provenance & Terraform IaC

Audits AWS S3 bucket exposure & unencrypted storage, untrusted SLSA builder identities in provenance statements, and Terraform infrastructure misconfigurations including masked hardcoded secrets:

```bash
./target/release/aegix cloud tests/fixtures/vulnerable-cloud/aws-s3-vulnerable.json
./target/release/aegix pipeline tests/fixtures/vulnerable-pipeline/slsa-tampered-digest.json
./target/release/aegix iac tests/fixtures/vulnerable-iac/terraform-vulnerable.tf
```

<p align="center">
  <img src="assets/working-cloud-iac.gif" alt="Aegix Working Workflow 2 — Multi-Cloud CSPM, SLSA Pipeline, and Terraform IaC Security" width="860" />
</p>

### 3. MITRE ATT&CK / STRIDE Threat Modeling & Tri-Factor CI Risk Gate

Maps SARIF findings onto STRIDE security properties and MITRE ATT&CK techniques (`T1068`, `T1190`, `T1499`, `T1552`, `T1611`), then enforces a Tri-Factor (`CVSS × EPSS × Reachability`) quality gate exiting non-zero on threshold violations:

```bash
./target/release/aegix threat tests/fixtures/threat/sarif_multi_domain.json
./target/release/aegix risk tests/fixtures/threat/sarif_multi_domain.json --no-cargo-metadata
```

<p align="center">
  <img src="assets/working-threat-risk.gif" alt="Aegix Working Workflow 3 — STRIDE Threat Profile, MITRE ATT&CK Matrix, and Tri-Factor Risk Gate" width="860" />
</p>

---

## 💚 Sponsor Aegix

Aegix is maintained in the open by one person. Sponsorship funds maintenance
time, security response, release engineering, and the proof work a scanner
needs: fixtures, fuzzing, benchmarks, and independent review.

Sponsors do not get different scan results, hidden findings, or influence over
security verdicts. The Apache-2.0 CLI stays the same for everyone.

- [Sponsorship tiers and use of funds](SPONSORSHIP.md)
- [Current sponsors](SPONSORS.md)
- [Sponsor via GitHub Sponsors](https://github.com/sponsors/yusufjohn-shaik)

## 🤝 Community & Contributing

Aegix is developed in the open and welcomes contributions of all sizes — from bug fixes, new detection rules, and paired test fixtures to P0 security hardening ([TODO.md](TODO.md)) and core engine enhancements.

- 💡 **Get Started:** Read [CONTRIBUTING.md](CONTRIBUTING.md) for the workspace crate map, local test commands, and rule/fixture guidelines.
- 📝 **Changelog:** Release notes and upgrade notes live in [CHANGELOG.md](CHANGELOG.md).
- 🛡️ **Commit & Quality Gate:** Every commit requires a **Developer Certificate of Origin** sign-off (`git commit -s`), clean `clippy` / `rustfmt`, and automated test coverage.
- 📜 **Standards:** All contributors agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
- 🏛️ **Governance:** Decision-making and the open-core boundary are described in [GOVERNANCE.md](GOVERNANCE.md) and [MAINTAINERS.md](MAINTAINERS.md).
- 💚 **Sponsorship:** If Aegix saves you time, consider [sponsoring the project](SPONSORSHIP.md). Sponsors never receive different scan results.

---

## ⚖️ Legal Safe Harbor & Ethical Research

Aegix is built **strictly for defensive security auditing, authorized vulnerability research, and continuous remediation**.

- Review our [Legal Safe Harbor Agreement](LEGAL_SAFE_HARBOR.md) covering safe-harbor protections under the US CFAA, UK Computer Misuse Act, and Indian IT Act.
- Vulnerabilities within Aegix should be reported privately via [GitHub Security Advisories](https://github.com/yusufjohn-shaik/AEGIX/security/advisories) as detailed in our [Security Policy](SECURITY.md).

---

## 📄 License

Aegix is open-source software licensed under the **[Apache License, Version 2.0](LICENSE)**.
