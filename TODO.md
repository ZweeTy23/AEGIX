# 📋 Aegix Master TODO & Execution Backlog

This document is the permanent, exhaustive tracking log for all improvements, technical debts, roadmap milestones, and commercialization requirements for the **Aegix** platform.

---

## ⚡ BUCKET 1: WHAT WE HAVE TO DO NOW (During Modules 10–21)

These items address core credibility, developer adoption primitives, parser robustness, and roadmap execution. They must be implemented inline before or alongside the remaining modules.

### Phase 1.1: Immediate Credibility & Tone Correction (Completed ✅)
- [x] **README Tone Overhaul:** Rewrote `README.md` to remove marketing hyperbole (e.g. dropped *"#1 open-source security project"*, *"mathematically immune to ReDoS"*). Replaced with exact, measurable engineering claims (e.g. *"Linear-time non-backtracking DFA regular expression engine avoiding ReDoS worst-cases"*, *"Zero external runtime JVM/Python dependencies"*).
- [x] **Formal Threat Model (`SECURITY_MODEL.md`):** Published an honest, developer-first document defining:
  - Exact detection capabilities and boundaries.
  - Explicit **Non-Goals** (e.g., cannot detect complex business-logic authorization bypasses or cross-service semantic flaws without full runtime tracing).
  - Parser security and local execution boundaries.
- [x] **CI Dogfooding (`.github/workflows/dco_and_lint.yml`):** Run Aegix on itself in GitHub Actions CI:
  - Build `aegix` release binary.
  - Run `aegix scan .` (SAST) on the workspace itself and verify SARIF telemetry export.
- [x] **Project Renaming Decision & Refactor:** Migrated away from the generic/trademark-conflicted name *"Aegix"* to **Aegix** (`aegix`). Updated CLI binary target, Clap definitions, and integration tests.

### Phase 1.2: Core Adoption Primitives (In-Engine Mechanics - Completed ✅)
- [x] **Baseline File Support (`--baseline <FILE>`):**
  - Implemented `--save-baseline .aegix-baseline.json` and `--baseline .aegix-baseline.json`.
  - Suppresses pre-existing legacy findings so enterprise teams can adopt the scanner on legacy repositories without breaking CI builds.
- [x] **Inline Suppression Comments:**
  - Support code comments to suppress specific findings in code:
    - `# aegix:ignore <RULE_ID> [reason]` (Python, Bash, YAML, Dockerfile)
    - `// aegix:ignore <RULE_ID> [reason]` (Rust, Go, C/C++, JS/TS)
    - `/* aegix:ignore <RULE_ID> */` (CSS, C/Rust block comments)
    - `<!-- aegix:ignore <RULE_ID> -->` (HTML/XML)
    - Backward compatible with `aegix:ignore`.
- [x] **Confidence Ratings on Findings:**
  - Added typed confidence enum (`High`, `Medium`, `Low`) to every `SarifResult` / `Finding` alongside Severity and integrated into SARIF metadata and terminal reporting.

### Phase 1.3: Parser Rigor & Defensive Hardening
- [ ] **Parser Fuzz Testing (`cargo-fuzz` / libFuzzer):**
  - Setup `fuzz/` target to fuzz untrusted parsers against memory exhaustion, infinite loops, and panics:
    - `fuzz_cargo_lock`: Cargo.lock TOML dependency parser.
    - `fuzz_npm_lock`: package-lock.json v1/v2/v3 parser.
    - `fuzz_dockerfile`: Dockerfile directive parser.
    - `fuzz_oci_tar`: Tarball header extractor and path traversal / zip-slip prevention.
    - `fuzz_hcl`: Terraform HCL block parser and nesting bound.
    - `fuzz_plist`: XML/binary plist and entitlements depth guard.
    - `fuzz_openapi`: OpenAPI 3.0/3.1 and Swagger 2.0 spec parser.
    - `fuzz_yaml`: bounded YAML parsing across the API, cloud, IaC, and pipeline engines, including alias bombs.
- [ ] **Paired Regression Test Fixtures:**
  - Ensure every security rule in SAST, Secret, Container, and DAST has paired **known-bad (true positive)** and **known-good (true negative)** test fixtures.

### Phase 1.4: Core Engine Upgrades (Modules 10–15)
- [x] **Module 10: API Security & Spec Fuzzing (`aegix-api` / `aegix-api`):** OpenAPI 3.0 / 3.1 & Swagger 2.0 contract validator and autonomous contract boundary mutation fuzzing engine.
- [x] **Module 11: Cloud Security (`aegix-cloud` / `aegix-cloud`):** AWS, GCP, Azure IAM and cloud security posture (CSPM/CIEM).
- [x] **Module 12: IaC Security (`aegix-iac` / `aegix-iac`):** Terraform, Kubernetes, Helm static security linters and posture evaluation.
- [x] **Module 13: CI/CD Pipeline & SLSA Provenance (`aegix-pipeline` / `aegix-pipeline`):** GitHub Actions & GitLab CI workflow auditor, DSSE envelope unwrapper, and SLSA v0.2/v1.0 provenance verifier.
- [x] **Module 14: Mobile Security (`aegix-mobile` / `aegix-mobile`):** Android APK (`AndroidManifest.xml`, `network_security_config.xml`) & iOS IPA (`Info.plist`, `*.entitlements`) static security auditor, AXML / binary plist ingestion, and MASVS/OWASP rules engine.
- [x] **Module 15: Threat Modeling & ATT&CK Matrix (`aegix-threat` / `aegix-threat`):** Automated MITRE ATT&CK Enterprise/Cloud/Mobile/Container matrix mapping, STRIDE classification, asymptotic saturation scoring, and ATT&CK Navigator v4.5/v5.0 layer export.
- [ ] **Live Vulnerability Advisory Sync:** Automated synchronization with live OSV.dev and GitHub Security Advisories. *Signed offline/mirror advisory bundles and `aegix db update|status|verify` landed as the trust foundation; opt-in OSV.dev querying with a timestamped local cache landed in `aegix audit --osv`; live GitHub Security Advisories sync, automatic polling, and canary rollout automation remain open.*
- [x] **Signed Content Bundle Foundation (`aegix-bundle`):** DSSE/Ed25519 envelopes with compiled pinned root key `aegix-bundle-root-2026a`, key rotation/revocation and validity windows independent of the pipeline keyring, strict advisory content schema, anti-rollback/replay rejection, expiry and minimum-binary checks, bounded atomic store with last-known-good copy, offline `--bundle` and HTTPS `--url` import, and `aegix audit` consumption with embedded fallback.
- [ ] **Content Bundle Supply Chain & Additional Kinds:** reproducible/SLSA-attested bundle publication and SBOM, canary/staged rollout, signing workflow, and strict content schemas for SAST/secret/IaC rules (non-advisory kinds currently fail closed).
- [ ] **Verified Secret Liveness Checks:** Optional safe active API verification (`--verify-secrets`) to test if discovered keys are active.

### Phase 1.5: The Autonomous Differentiators (Modules 16–19)
- [x] **Module 16: Model Context Protocol (MCP) Server (`aegix-mcp` / `aegix-mcp`):** Native JSON-RPC 2.0 stdio MCP server enabling Cursor, Claude Code, Antigravity, and AI coding agents to invoke scans, query rules and threat models, and receive AST fix prompts.
- [x] **Module 17: Attack Path Engine (`aegix-graph` / `aegix-graph`):** In-memory Directed Graph (DG) connecting external entrypoints $\to$ services $\to$ reachable vulnerabilities $\to$ leaked secrets $\to$ assets $\to$ privilege escalation $\to$ terminal impacts, compounding path risk scoring, cut-vertex choke point isolation, and multi-format exporters (Terminal, Mermaid, JSON, SARIF CodeFlow).
- [x] **Module 18: Tri-Factor Prioritizer (`aegix-risk` / `aegix-risk`):**
  - Implemented Cargo dependency graph resolution (`cargo metadata` with scrubbed host-RCE defenses + pure-Rust `Cargo.toml`/`Cargo.lock` fallback) and zero-dependency deterministic Rust source call-graph reachability (`VerifiedReachable` through `Unreachable`).
  - Computes basis-point mathematical risk $\text{Score} = \text{round}_2(\text{CVSS} \times \text{EPSS} \times \text{Reachability})$ with calibrated priority tiers, offline EPSS catalog integration, SARIF `codeFlows`, CLI (`aegix risk`), and MCP (`aegix_risk`) support.
- [x] **Module 19: Deterministic AST & Autonomous Remediation (`aegix-fix` / `aegix-fix`):**
  - Implemented pure-Rust, zero-dependency multi-language AST state machines and tokenizers for Python, JavaScript/TypeScript, Go, and Rust without external C toolchains or unsafe code.
  - Intra-procedural def-use taint flow analysis tracking untrusted Sources (HTTP params, headers, CLI args, env vars) through Propagators to Sinks (SQL execution, OS command injection, path traversal, hardcoded secrets).
  - Context-aware surgical patch synthesis with parameterized query drivers (`?`, `%s`, `$1`), safe command argument arrays, path containment guards, and env var extraction.
  - Reverse line-offset patch application, POSIX unified diff generation (`diff -u`) with hunk coalescing, and autonomous eradication unit test generation for pytest, Jest, Go testing, and cargo test.
  - Full CLI (`aegix fix`) and MCP (`aegix_fix`) tool integration with `--dry-run`, `--auto`, `--sarif`, `--rules`, and `--output-diff` support.

### Phase 1.6: Developer Interfaces (Modules 20–21)
- [x] **Module 20: Terminal Dashboard & Executive Reporting (`aegix-ui` / `aegix-ui`):**
  - Implemented executive metrics aggregator calculating Security Posture Score (0-100), severity distributions, and compliance scorecards (OWASP Top 10, CIS Benchmarks, MITRE ATT&CK).
  - Standalone single-file HTML and printable PDF report generator with embedded responsive CSS, inline vector SVG gauges and charts, and zero external CDN dependencies.
  - Rich ANSI terminal dashboard widgets with Unicode box borders, severity gauges, and executive KPI cards.
  - Wired `aegix report` CLI subcommand (`--html`, `--json`, `--sarif`, `--no-terminal`) and `aegix_report` MCP tool.
- [x] **Module 21: Release Automation & Multi-Arch Packaging (`aegix-dist` / `aegix-dist`):**
  - Multi-architecture release manifest builder (`release-manifest.json`) and streaming SHA-256 / SHA-512 cryptographic digest matrix.
  - Constant-time byte array equality verification eliminating timing side-channels and monotonic SemVer progression enforcement rejecting downgrades.
  - Pure-Rust deterministic POSIX 1003.1 ustar archive packager (`.tar.gz`) on top of `flate2` with normalized UID/GID (0:0), fixed mtimes (`1700000000`), and standardized permissions (`0o755`/`0o644`).
  - Packaging metadata generators for Homebrew formula (`aegix.rb`), Debian control (`DEBIAN/control`), RPM spec (`aegix.spec`), and minimal distroless unprivileged OCI Dockerfile (`FROM scratch`, UID 10001:10001).
  - Cross-platform atomic self-updater with pre-swap canary smoke verification, same-directory staged candidate copy (avoiding cross-volume rename), Windows rename/rollback handling, and automatic rollback on health-check failure. On Windows, a staged candidate is applied after the running process exits by a detached helper that smoke-tests the new `aegix.exe`, rolls back on failure, and logs the outcome beside the executable.
  - Full CLI integration (`aegix dist build|manifest|verify|package`, `aegix update`) and MCP tool (`aegix_dist`).

---

## 🚀 BUCKET 2: WHAT WE HAVE TO DO AFTER 21 MODULES (Launch, Scale & Commercialize)

These items focus on security hardening, packaging distribution, community building, empirical benchmarks, and business model monetization now that the 21-module core engine is complete.

---

### Phase 2.0: Post-21 Modules Security Audit Hardening & System Upgrades Sprint
Comprehensive security audit remediation and system-wide upgrades prioritized for execution immediately following the completion of Modules 1–21.

#### 0. Threat Model: What an Attacker Controls
Aegix is a local security tool processing untrusted input. An attacker does not need to compromise the scanner host directly — they just need to entice a developer or CI pipeline to scan their repo, spec, archive, or URL.
- **Source files and filenames:** Crafted file names (e.g. `<img src=x onerror=...>.py`) in a scanned repository.
- **OpenAPI/Swagger specs:** Spec files declaring external `$ref` and untrusted `servers` URLs.
- **Archives:** APK, IPA, ZIP, and OCI image archives containing attacker-manipulated headers, compression declarations, and chunk sizes.
- **SARIF & Baseline files:** Tampered partial fingerprints and synthetic findings fed to `aegix risk`, `trace`, `report`, or MCP tools.
- **Target HTTP responses:** SSRF via redirects, unbounded `Retry-After`, parameter reflection, and DNS rebinding during dynamic probes.
- **MCP tool arguments:** Arbitrary paths or malicious injection delivered via autonomous AI agents or indirect prompt injections.

#### 1. Confirmed Exploits: Critical (P0)
- [x] **C1: Scope Gate is Optional and Forgeable (`aegix-cli`, `aegix-dast`, `aegix-api`, `aegix-net`):** *(Closed 2026-12-03)*
  - **Attack:** Omission of `--scope` causes `cli/main.rs:1100-1139` to synthesize an ephemeral unsigned scope authorizing any target. Omission of `--scope-key` accepts forged/unsigned scope YAML files. `ApiConfig::scope_key` is never read (`api/models.rs:149`), and engines never verify HMAC signatures (`api/fuzzer.rs:49-85`). `aegix dast http://10.0.0.5:8080` probes internal hosts while falsely asserting authorization is enforced.
  - **Fix:** Make `--scope` and `--scope-key` mandatory by default, moving local unverified testing behind `--allow-localhost-unverified`; enforce cryptographic HMAC validation inside `ScopeGate` construction across all network engines.
  - **Status:** Closed. `recon`, `dast`, and live `api` fuzzing now require a signed scope; `--allow-localhost-unverified` is loopback-only; `aegix scope sign|verify` added; `ScopeGate::require_authorized()` is called by every network engine. Regression tests in `aegix-net/tests/scope_test.rs`, `aegix-cli/tests/recon_cli_test.rs`, and `dast_cli_test.rs`.
- [x] **C2: OpenAPI `$ref` Arbitrary File Read & Decompression Hang (`aegix-api`):** *(Closed 2026-12-03)*
  - **Attack:** In `api/parser.rs:28-33, 654-669`, passing a bare filename (e.g. `spec.yaml`) sets `path.parent() == ""`; canonicalization fallback leaves `""`, and `starts_with("")` evaluates to true for every path. An attacker spec referencing `$ref: /etc/passwd` or `$ref: ../../.aws/credentials` leaks host secrets in findings; referencing `$ref: /dev/zero` triggers unbounded reads and process OOM.
  - **Fix:** Canonicalize base directory with fallback to `std::env::current_dir()`; strictly enforce directory containment (`canonical_target.starts_with(&base_dir)`) and bound file reads with `.take(MAX_SPEC_BYTES)`.
  - **Status:** Closed. `parse_spec_file` canonicalizes the spec directory and resolves bare filenames against the current directory; every external `$ref` target is canonicalized and must stay inside that directory. Reads accept only regular files and are capped at 10 MB via metadata plus a bounded `take()` read, so `/dev/zero`, FIFOs, and oversized files fail closed. Regression tests cover bare-filename escapes, `../` traversal, valid in-directory refs, sparse oversized files, and `/dev/zero`.
- [x] **C3: SSRF to Internal & Cloud Metadata Networks (`aegix-net`, `aegix-dast`):** *(Closed 2026-12-03)*
  - **Attack:** In `net/cidr.rs:105-181`, `is_bogon_or_metadata` omits RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`, including Alibaba IMDS `100.100.100.200`), IPv6 ULA (`fc00::/7` except `fd00:ec2::254`), and 6to4. Domain-only scopes authorize any hostname; redirects in `dast/client.rs:239-250` re-validate through this weak gate. An in-scope endpoint redirecting to cloud metadata yields authenticated probes with caller-supplied headers.
  - **Fix:** Expand bogon filtering to cover all private, CGNAT, Alibaba metadata, and IPv6 ULA ranges; fail closed on redirects and re-validate resolved IPs against the hardened bogon filter before following.
  - **Status:** Closed. RFC 1918, CGNAT, Alibaba IMDS, IPv6 ULA/site-local, 6to4, NAT64, documentation, benchmark, and reserved ranges are classified; metadata/link-local/multicast are hard-blocked even when a scope authorizes them; private ranges require an explicit CIDR; default routes are rejected; redirects re-validate every hop.
- [x] **C4: MCP Tools Unconfined Path Access (`aegix-mcp`):** *(Closed 2026-12-03)*
  - **Attack:** In `mcp/executor/facade.rs:62-79, 923-1056, 1075-1108`, `extract_path()` only checks `path.exists()`. An AI agent executing `aegix_scan {"path":"/root/.ssh"}` streams private keys into LLM context; `aegix_fix {"path":"/etc","auto_apply":true}` rewrites system files; `sarif_path: "/proc/self/environ"` leaks process secrets.
  - **Fix:** Confine MCP tool paths strictly to the workspace root directory; reject paths resolving outside the workspace; enforce read-only execution by default and require explicit confirmation for patch application.
  - **Status:** Closed. `AegixEngineFacade` carries a canonical `workspace_root`; every `path`, `baseline`, `sarif_path`, `manifest_path`, and `target_dir` is canonicalized and rejected if it escapes the root (including symlink escapes). `aegix mcp` accepts `--workspace <DIR>` and is read-only unless `--allow-write` is passed; `aegix_fix` refuses `auto_apply` in read-only mode and re-validates every patch/test path before writing. `aegix-dist` now rejects manifest asset names containing path separators or traversal. Regression tests in `aegix-mcp/tests/workspace_confinement_test.rs` and `aegix-dist/src/manifest.rs`.

#### 2. Confirmed Exploits: High (P0/P1)
- [x] **H5: SLSA / DSSE Provenance Accepted With Zero Signature Check (`aegix-pipeline`):** *(Closed 2026-12-03)*
  - **Attack:** In `pipeline/parser.rs:69-85`, `PipelineParser::parse_slsa_or_dsse` decodes `DsseEnvelope.payload` and completely ignores `envelope.signatures`. A forged in-toto attestation claiming a trusted builder and matching digest passes the provenance gate.
  - **Fix:** Enforce cryptographic signature verification (Ed25519/ECDSA) against trusted builder public keys before accepting provenance assertions.
  - **Status:** Closed. Added a `dsse.rs` module with DSSE v1 pre-authentication encoding (`"DSSEv1 " SP len(payloadType) SP payloadType SP len(payload) SP payload`) and Ed25519/ECDSA P-256 verification via `ring`. A `TrustedKeyRing` is loaded from a JSON file (or inline JSON) containing base64-encoded public keys with optional `keyid` bindings. The parser now records the verification state on every `SlsaStatement` (`Unsigned`, `Verified`, `Invalid`, or `Unverified` due to missing keys). The `DefaultSlsaAuditor` emits `CG-PIPE-011` unless the statement carries a verified signature matching a trusted builder key. New flags: `--trusted-keyring <FILE>` on the CLI and `trusted_keyring` argument for the MCP tool. Regression tests cover unsigned provenance, valid DSSE signatures, tampered payloads, missing keyring, and the existing tampered-digest fixture now also flags `CG-PIPE-011`.
- [x] **H6: Archive Parser Allocation DoS from Attacker-Declared Headers (`aegix-mobile`):** *(Closed 2026-12-03)*
  - **Attack:** In `mobile/parser.rs:294-332, 813-827, 1071-1092`, a 40-byte ZIP header with `compressed_size = 0xFFFFFFFF` triggers a 4 GiB allocation; AXML `string_count = 0xFFFFFFFF` requests ~32 GiB; resource-map chunk with `chunk_size < 8` underflows `chunk_size - 8` $\to$ debug panic or infinite release loop. A tiny crafted APK crashes CI runners.
  - **Fix:** Enforce hard allocation ceilings (max 64 MB per entry, max 10,000 entries); add underflow protection for chunk headers; reject oversized archive declarations.
  - **Status:** Closed. ZIP extraction now rejects entries whose declared compressed size exceeds 64 MB before allocating, caps archives at 10,000 entries and 64 MB of retained decompressed content, and keeps streaming skips for non-matching entries. AXML string counts are clamped to the bytes actually present in the chunk (plus a 100,000-string ceiling), and resource-map chunks smaller than their 8-byte header return an error instead of underflowing. Regression tests in `aegix-mobile/tests/parser_test.rs` cover the 4 GiB declaration, the entry-count cap, a 0xFFFFFFFF string count, and the short resource-map chunk.
- [x] **H7: External Subprocess Runners Bypass Security Controls (`aegix-dast`, `aegix-api`, `aegix-proc`):** *(Closed 2026-12-03)*
  - **Attack:** In `dast/nuclei.rs:27-49`, `api/schemathesis.rs:15-68`, and `proc/supervisor.rs:22-27`, `--nuclei` and `--schemathesis` pass raw URLs and headers to subprocesses without ScopeGate enforcement, DNS pinning, or environment sanitization. Subprocesses inherit `AEGIX_SCOPE_KEY`, cloud credentials (`AWS_*`), and `PATH`. Additionally, `config.insecure` wrongly maps to `--validate-schema=false` instead of TLS bypass.
  - **Fix:** Scrub subprocess environments to a minimal safe allowlist (`PATH`, `HOME`, `LANG`); enforce network namespace / proxy egress controls; map `config.insecure` correctly to `--tls-verify false`.
  - **Status:** Closed. `aegix-proc::execute_process` now clears the inherited environment and re-adds only `PATH`, `HOME`, and `LANG`; explicit per-call overrides remain supported. Nuclei and Schemathesis both build the same fail-closed `ScopeGate` as the native engines, validate the target host/port before spawning, and route every plain HTTP request and `CONNECT` tunnel through a loopback `ScopeProxy` that re-resolves and validates each address. Nuclei also runs with `-disable-redirects` and `-pt http`, so a permitted host cannot redirect the scan into an internal network and non-HTTP/file/code templates cannot execute; Schemathesis runs with `--max-redirects 0`. `config.insecure` now maps to Schemathesis's `--tls-verify false` instead of disabling schema validation. Regression tests cover environment scrubbing, nuclei argument hardening, proxy forwarding and scope refusal, out-of-scope refusal before spawn, and the insecure flag mapping.
- [x] **H8: Stored XSS in Standalone HTML Reports (`aegix-ui`):** *(Closed 2026-12-03)*
  - **Attack:** In `ui/html.rs:90-147, 157`, dynamic fields (`f.file_path`, `rule_id`, `title`, `remediation`, engine tags) are interpolated into HTML using raw `format!`. A repo file named `<img src=x onerror=alert(document.domain)>.py` executes arbitrary JavaScript when an analyst opens the report.
  - **Fix:** Implement robust contextual HTML entity escaping (`html_escape`) for all dynamic strings rendered into HTML/SVG reports.
  - **Status:** Closed. `DefaultHtmlReportGenerator::html_escape` escapes `&`, `<`, `>`, `"`, and `'`, and is applied to every untrusted value: report title, target, timestamp, posture label, engine names, compliance framework/requirement/status, and all finding fields (rule ID, severity, title, path, engine, remediation). Numeric counts and derived CSS classes remain unescaped by design. A regression test injects `<img src=x onerror=...>` into every field and asserts the raw tag never reaches the output.
- [x] **H9: Autonomous AST Code Fixes Making Vulnerabilities Worse (`aegix-fix`):** *(Closed 2026-12-03)*
  - **Attack:** In `fix/synthesizer/command.rs:41-81`, `sql.rs:39-47`, and `test_gen/python.rs:23-38`: `os.system(user_cmd)` rewrites to `subprocess.run(["sh","-c",user_cmd], shell=False)` (still shell injection, plus missing `import subprocess`); JS `exec()` rewrites to `execFile("cat", [...])` hardcoding an unrelated binary; Go `exec.Command(name)` runs an attacker-chosen binary; SQL patches replace real queries with hardcoded literals; generated regression tests assert properties of literal strings without importing fixed functions, producing green CI runs on broken code.
  - **Fix:** Redesign patch synthesizers to use genuine parameterized drivers, safe command tokenization arrays, and proper module imports; author integration benchmarks validating patch AST correctness.
  - **Status:** Closed. Command synthesis now requires a statically known program, parses the full argument expression (literal concatenation, f-strings, template literals, argv arrays), rejects shell wrappers (`sh`/`bash`/`cmd`/PowerShell), refuses attacker-chosen binaries and `shell=true`-style options, and emits `subprocess.run([...], shell=False)`, `execFile(program, [...])`, `exec.Command(program, ...)`, or `std::process::Command::new(...).arg(...)` as appropriate. Python imports are alias-aware; JS/Go imports avoid duplicate bindings, including aliased and single-line Go imports; Rust builder chains preserve terminal calls (`.spawn()`, `.output()`) and refuse interleaved non-`.arg()` methods rather than dropping them. SQL synthesis recovers the real query from the sink call, requires exactly one tainted value, strips only the quotes that wrapped the interpolation, and refuses unknown shapes or multiple placeholders instead of inventing a query. The engine now reports unfixable findings instead of returning zero, and generated tests fail closed: Python imports and exercises the patched function, JavaScript syntax-checks the patched file, and Go/Rust tests are placed where `go test`/`cargo test` compile the patched package or crate. Regression tests cover `sh -c` rewrites, attacker-chosen binaries, f-string placeholders, real SQL queries, duplicate/aliased imports, multiple SQL placeholders, Rust method chains, and generated-test behavior on broken patches.
- [x] **H10: Fabricated Attack Paths & Cartesian Edge Proliferation (`aegix-graph`):** *(Closed 2026-12-03)*
  - **Attack:** In `graph/correlation.rs:118-131, 149-190, 215-235, 282-301` and `ingestion.rs:51-95`, Cartesian cross-joins connect unrelated vulnerabilities, secrets, and synthetic impact nodes. Ingest classification misses Aegix's own `CG-*` rule IDs, misclassifying findings and fabricating non-existent "exfiltration to cloud" attack graphs.
  - **Fix:** Ground graph correlation in actual verified call-graph and data-flow edges; map `CG-*` rule prefixes correctly; prune unverified edges.
  - **Status:** Closed. Correlation now creates an edge only when telemetry supplies evidence: a shared SARIF code-flow step or exact telemetry line, a shared file/URL/host, or an explicit metadata/asset reference. Unrelated findings are no longer cross-joined, and the correlator never synthesizes service, asset, privilege, or impact nodes; each edge records the evidence that justified it. `AttackGraph::prune_unverified_edges` removes pre-existing or third-party edges without evidence before and after correlation. Ingest classification now treats Aegix rule families as authoritative: `CG-SEC*`/`CG-SECR*` and embedded credential rules become secrets, `CG-NET-PORT-*`/`CG-DAST-EXPO-*`/`CG-RULE-*` become entrypoints, IaC/container/pipeline/mobile privilege and secret rules map to privilege/secret nodes, and the remaining `CG-*` families map to vulnerabilities or assets instead of being misread from tool-name heuristics. Unreachable findings (reachability status `unreachable` or score `0`) are excluded from service→vulnerability and vulnerability→secret edges. Regression coverage includes unrelated-finding isolation, no synthetic nodes, independent-chain separation, code-flow grounding, metadata grounding, unreachable pruning, evidence pruning, and the full `CG-*` classification matrix.
- [x] **H11: DNS Pinning Fail-Open & Multi-Port Validation Bypass (`aegix-dast`, `aegix-net`):** *(Closed 2026-12-03)*
  - **Attack:** In `dast/client.rs:18-53`, `net/engine.rs:114-131`, and `net/scope.rs:288-297`, `PinnedResolver` falls back to live unvalidated DNS on cache miss and keys only by hostname (bracketed IPv6 `[::1]` guarantees a miss). Only `effective_ports.first()` is validated (`--ports 80,22,3389` scans all three), and `authorized_ports` is omitted from HMAC scope signatures.
  - **Fix:** Fail closed on resolver cache misses; strip IPv6 brackets; validate every port in port scan requests; include `authorized_ports` in HMAC signatures.
  - **Status:** Closed. `PinnedResolver` returns an error on cache miss instead of live DNS; pin keys normalize brackets and case; every port is validated against the pinned IP; HMAC canonical format `aegix-scope-v2` signs `authorized_ports` with length-prefixed fields and constant-time comparison.

#### 3. Medium & Systemic Robustness Issues (P1/P2)
- [x] **Detection Suppression & Baseline Collisions:** *(Closed 2026-12-04)*
  - **Fix:** Parse suppression directives only from real comments (line, block, hash, HTML), never from strings, template literals, or URLs; require an explicit rule ID or `ALL`/`*`; reject bare `aegix:ignore`.
  - **Fix:** Recompute fingerprints locally with a delimiter-safe, length-prefixed SHA-256 over rule ID and primary location (`logicalLocationTokenHash/v2`); ignore stored `partialFingerprints`. Bump the baseline format to `2.0.0` and reject v1 baselines with a regenerate message.
  - **Status:** Closed. `aegix-core/src/suppression.rs` tracks block comments, strings, template literals, URLs, and hash comments; regression tests cover string-literal directives, multi-line templates, explicit IDs, and wildcard-only suppression. `aegix-core/src/sarif.rs` owns canonical fingerprints, and every engine (SAST, secret, SCA, mobile, pipeline, IaC, cloud, API, threat) generates and filters baselines through that scheme. Baseline load is bounded and symlink-safe; save uses a same-directory temp file and atomic rename. Tests cover generate → filter round trips, v1 rejection, symlink rejection, and location/column collisions.
- [x] **False Assurance & Swallowed Errors:** *(Closed 2026-12-04)*
  - **Fix:** Replace `if let Ok(...)` engine calls with explicit per-engine failure recording; a partial scan must never print a clean result.
  - **Status:** Closed. `aegix-mcp` records each engine failure, only runs applicable engines, treats a requested baseline that fails to load as a scan failure, and labels reports `(partial)` with a `Scan Incomplete` section. The clean message is emitted only with zero findings and zero engine failures. Regression tests cover partial scans and zero-finding clean scans.
- [x] **Terminal & Prompt Injection:** *(Closed 2026-12-04)*
  - **Fix:** Sanitize untrusted rule IDs, paths, messages, and banners before terminal or Markdown output.
  - **Status:** Closed. `aegix-core/src/text.rs` provides `sanitize_terminal` and `sanitize_markdown_cell`, which strip ANSI/control sequences, escape Markdown table/code delimiters, and truncate on character boundaries. Applied across CLI output, MCP reports, UI, graph, cloud/IaC formatters, threat reports, and the risk terminal exporter. Tests cover ANSI stripping, Markdown table/code-span breakout, backslash escaping, and multi-byte truncation.
- [x] **Symlink Escapes & Size Limit Bypasses:** *(Closed 2026-12-04)*
  - **Fix:** Open every scan target with `O_NOFOLLOW`, require a regular file, and enforce a hard byte ceiling; make directory walkers fail closed instead of returning an empty file list.
  - **Status:** Closed. `aegix-core/src/safe_fs.rs` centralizes no-follow opens, bounded reads, regular-file checks, and `DEFAULT_MAX_FILE_BYTES`; SAST, secret, SCA, mobile, pipeline, IaC, cloud, container, API, threat, and fix paths use it. Direct file arguments, lockfiles, manifests, baselines, SARIF inputs, and artifacts reject symlinks/non-regular targets and oversized files. Walker traversal and parse errors propagate as scan failures. Regression tests cover symlink targets, oversized files, character devices, non-UTF-8 input, and direct-target bypasses across engines.
- [x] **Resource Exhaustion & Decompression Bombs:** *(Closed 2026-12-04 for security bounds)*
  - **Fix:** Cap `Retry-After`; bound reflection probes; bound OCI tar/gzip expansion; bound every file/stdin read; make secret masking UTF-8 safe.
  - **Status:** Closed for the listed trust issues. `Retry-After` is capped at 30 seconds; DAST reflection probing is capped at 20 parameters and 128-character names; OCI archives are limited to 4 GiB total tar data, 2 GiB per entry, with overflow-checked sizes and bounded gzip/tar reads; pipeline, IaC, cloud, container, and MCP reads are bounded and fail closed. `mask_secret` no longer slices at invalid UTF-8 boundaries. Remaining per-finding full-file line-hint rescans in the pipeline parser are a P2 performance follow-up, not a trust bypass.
- [x] **MCP Transport Buffer & Frame Handling:** *(Closed 2026-12-04)*
  - **Fix:** Enforce the frame ceiling while reading, not after buffering the whole line; skip blank frames and return clean EOF; reject invalid UTF-8 without killing the session.
  - **Status:** Closed. `aegix-mcp/src/transport.rs` reads frames incrementally against `max_frame_bytes`, rejects oversize frames with `McpError::InvalidRequest`, rejects invalid UTF-8 with a parse error, skips blank frames, and returns `None` on clean EOF. Tests cover normal frames, oversize frames without buffering, invalid UTF-8, and blank-frame/EOF handling.
- [x] **Rule Evasion via Attacker Metadata:** *(Closed 2026-12-04)*
  - **Fix:** Stop suppressing findings based on Kubernetes namespace/name; treat IAM conditions as restricting only when every operator and value is recognized and non-vacuous; track HCL braces lexically.
  - **Status:** Closed. K8s system workloads are reported like any other workload. Cloud IAM conditions require a known operator, a non-empty operand map, and every value to be a concrete non-wildcard scalar/array; unknown operators and `"*"` values fail closed. `HclScanState` ignores braces inside strings, escaped quotes, line/block comments, and heredocs. Regression tests cover kube-system suppression removal, wildcard/unknown/empty IAM conditions, and HCL brace evasion.
- [x] **Panic from Non-ASCII Secret Values:** *(Closed 2026-12-04)*
  - **Status:** Closed. `mask_secret` now truncates on character boundaries, so an emoji before a matched token cannot trigger a UTF-8 boundary panic.
- [x] **Subprocess Supervisor Concurrency & Safety:** *(Closed 2026-12-04)*
  - **Status:** Closed. The supervisor uses a safe `CommandExt::process_group(0)` instead of `unsafe pre_exec`, `kill_on_drop(true)`, checked PID conversion, and signals the process group only while the child is still unreaped (`try_wait` gated). Final `kill`/`wait` always reaps the direct child. Tests cover timeout cancellation, bounded output, environment scrubbing, parallel runs, and execution failures.
- [x] **Scoring Manipulation & Graph Truncation:** *(Closed 2026-12-04)*
  - **Status:** Closed. SARIF `cvss`, `epss`, `path_risk`, and `reachability` properties are ignored for scoring and suppression; scores come from external bundles, embedded advisories, CWE priors, or severity defaults. Call-graph resolution prefers unambiguous same-file callees and falls back conservatively. Graph traversal keeps a top-K candidate set and ranks the complete set; exceeding `MAX_TRAVERSAL_STEPS` returns an error instead of silently truncating. Regression tests cover untrusted SARIF score properties and traversal ranking.
- [x] **v1.0.1 Correctness Batch:** *(2026-12-07)*
  - SCA SARIF findings reference the lockfile that produced them; dashboard rows keep a uniform 80-column width with ANSI colors; the unimplemented `aegix mcp --port` was removed; explicit `--config` failures abort instead of silently using defaults; `general.log_level` and `general.workspace_dir` are honored; `serde_json` was bumped to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
- [x] **v1.1.0 Whole-Codebase Review Batch:** *(2026-12-10)*
  - `cargo metadata` is skipped when the scanned repository supplies any Cargo configuration between the manifest root and the repository boundary, closing tab-separated `build.rustc` execution; the child pins `RUSTUP_TOOLCHAIN` and disables `RUSTUP_AUTO_INSTALL`.
  - A shared bounded-YAML module rejects alias bombs in the API, cloud, IaC, and pipeline engines with a 2,000,000-node budget; a YAML fuzz target and corpus seed cover the path.
  - An auto-discovered `aegix.yaml` cannot set `reporting.output_file` or `general.workspace_dir`; explicit `--config` retains operator control. Configuration loading also runs the bounded YAML gate before Figment expands aliases, so a 414-byte alias bomb is ignored instead of aborting the CLI.
  - CLI and MCP SARIF, baseline, manifest, scope, and stdin reads are capped at 64 MiB; every report write refuses symlinks and non-regular files.
  - IPv4-compatible IPv6 addresses such as `::169.254.169.254` are canonicalized before bogon and CIDR checks.
- [x] **v1.1.1 Risk Fallback Read Caps:** *(2026-12-10)*
  - `aegix risk` reads root and member `Cargo.toml` plus `Cargo.lock` through the bounded, symlink-refusing reader (10 MiB manifests, 16 MiB lockfiles). A repository-forced fallback now returns a clear size-limit error instead of attempting a multi-gigabyte allocation. Regression tests cover oversized root manifests, member manifests, and lockfiles.
- [x] **v1.1.1 Fix Output & Reader Hardening:** *(2026-12-10)*
  - `aegix fix` writes generated tests and patched sources through `write_file_no_follow`: existing parent components are checked for symlinks, missing directories are created component by component, destination symlinks are replaced rather than followed, and Unix opens use `O_NOFOLLOW`. Test-write failures are reported. Regression tests include the original symlink-file and symlink-directory PoCs.
  - `--trusted-keyring` reads are bounded at 1 MiB and refuse symlinks; mobile secret masking is UTF-8 boundary-safe.
- [ ] **Stubs, Gaps & Dead Code (P2 product depth):**
  - [x] Replaced `chrono` with the maintained `time` crate (v1.1).
  - [x] Replaced `serde_yaml`/`unsafe-libyaml` with `serde_norway` (v1.1).
  - SCA ships 9 embedded advisories, parses Cargo, npm, Poetry, uv, Pipfile.lock, Go module lockfiles, and pinned pip `requirements*.txt`, attaches lockfile line hints to terminal/SARIF/risk output, can consume signed, versioned advisory bundles via `aegix db`, and supports opt-in OSV.dev synchronization with a timestamped offline cache (`aegix audit --osv`). Live GitHub Security Advisories sync, automatic polling, `go.mod` `replace` resolution, and broader advisory coverage remain open.
  - Container OCI does not traverse layer tarballs (returns 0 packages on real images).
  - `process.timeout_seconds` and `process.max_output_bytes` now limit supervised nuclei, nmap, and Schemathesis runs; internal Cargo metadata parsing keeps its own fixed ceiling. `reporting.sarif_enabled` and `reporting.output_file` are wired to scan/audit machine output.

#### 4. Attack Chains a Hacker Would Actually Use
1. **Repo PR $\to$ Analyst's Browser:** Malicious filename (`<img src=x onerror=...>.py`) + real secret $\to$ unescaped HTML report $\to$ stored XSS; simultaneously a string-literal `// aegix:ignore` hides the finding.
2. **Spec $\to$ Credentials Exfiltration:** `aegix api attacker.yaml` $\to$ `$ref: ~/.aws/credentials` $\to$ secrets surfaced in findings; `$ref: /dev/zero` $\to$ CI hang/OOM.
3. **APK $\to$ CI DoS:** Crafted 40-byte ZIP header $\to$ 4 GiB allocation $\to$ runner OOM; or AXML chunk underflow $\to$ hang.
4. **Domain Scope $\to$ Cloud Metadata SSRF:** In-scope domain with attacker DNS or redirect to Alibaba/AWS IMDS (`100.100.100.200` / `169.254.169.254`) $\to$ scoped GETs with custom headers; `--nuclei` runs subprocess with inherited `AWS_*` env and unvalidated URL.
5. **Malicious SARIF $\to$ MCP / Agent:** Attacker-supplied fingerprints suppress real findings; fabricated graph paths and ANSI/Markdown injection steer an AI agent.
6. **`fix --auto` $\to$ Lasting Backdoor:** Tool applies a patch that still allows shell injection (`subprocess.run(["sh","-c",user_cmd])`) and writes a passing test asserting a literal string property, so the vulnerability survives with a green CI badge.
7. **MCP $\to$ Filesystem Overwrite:** `aegix_fix` with `auto_apply: true` on an arbitrary path rewrites files outside the workspace (e.g. `/etc`).

#### 5. Fix Priority
- **P0 (before anyone uses this on a third party):** C1–C4, H5–H7 — make authorization mandatory and verified inside engines, canonicalize/confine all paths, cap all attacker-declared allocations, verify DSSE signatures, sandbox subprocess environments.
- **P1 (before trusting output):** H8–H11 plus suppression/baseline/symlink fixes and bounded readers — **closed 2026-12-04**. The proof gate now has paired fixtures, fuzz smoke targets, supply-chain CI, dogfooding, and a published self-audit.
- **P2 (before calling it reliable):** Live GHSA sync and OSV polling/canary rollout, real taint-aware SAST, working container layer traversal, rate limiting, config plumbing, and published precision/recall benchmarks.

#### 6. The Gap, Translated into Dev Language
| What a dev wants | Aegix today | What to build |
| :--- | :--- | :--- |
| **"Catch the CVE in my dependencies"** | 9 embedded advisories, signed advisory bundles, and opt-in OSV.dev sync with offline cache | Live GHSA sync, automatic polling, and staged bundle rollout |
| **"Don't waste my time with false alarms"** | Regex SAST, off-by-one lines, colliding fingerprints | Syntax-aware rules, dedupe, confidence-gated defaults |
| **"Tell me how to fix it"** | `aegix fix` exists but unproven | Verified syntax-preserving patches + generated tests |
| **"Install it in 10 seconds"** | Build from source only | Prebuilt binaries, package managers, pre-commit hook |
| **"Put it in my PR/CI/IDE"** | SARIF works; rest partial | GitHub Action, PR bot, VS Code inline diagnostics |
| **"Don't become a new attack vector"** | P0/P1 findings closed; proof gates in CI | Keep the self-audit and regression suites current — non-negotiable |

---

### Execution Roadmap: From Hardened Core to 10/10 Platform

#### Phase 0: Trust & Self-Audit Elimination (P0 — Immediate)
- Close C1–C4 and H5–H7:
  - Enforce mandatory scope HMAC verification inside engines; gate localhost behind `--allow-localhost-unverified`.
  - Enforce strict directory containment and size limits on OpenAPI `$ref`.
  - Add comprehensive bogon filtering (RFC 1918, CGNAT, Alibaba IMDS 100.100.100.200, IPv6 ULA) and fail-closed redirect re-validation.
  - Confine MCP tool paths strictly to workspace roots.
  - Enforce DSSE provenance signature checks.
  - Cap all parser allocations (ZIP headers, AXML strings, chunk headers).
  - Isolate external subprocess environments (scrubbed env, no credential leaks).
- Add regression test fixtures and cargo-fuzz targets for each fix.
- Reconcile `SECURITY_MODEL.md` and `README.md` with factual architecture.

#### Phase 1: Detection Depth & Scanner Soundness (P1 — Product Value)
- **SCA Overhaul:** Live OSV.dev and GHSA synchronization with local offline cache and timestamp; expand embedded advisory catalog; add Poetry/Pipfile and Go module support; fix direct vs transitive heuristics. *Signed advisory bundle trust foundation (`aegix-bundle`, `aegix db`, strict bundle schema, anti-rollback store), Poetry/uv/Pipfile/Go parsers, direct/transitive heuristics, package line hints, and opt-in OSV.dev sync with an offline cache are implemented; live GHSA sync and automatic polling remain open.*
- **Syntax-Aware SAST:** Move beyond pure regex by leveraging tokenizer/AST state machines; implement inter-procedural taint propagation; fix line number calculation and suppression collisions.
- **Secret Verification:** Provider-specific checksum validation (AWS AKIA, GitHub, Stripe); multi-line PEM handling; reduce masked-character leakage.
- **Container Scanning:** Traverse `manifest.json` and nested layer tarballs with streaming decompression limits.
- **DAST Rate Limiting:** Actively enforce `max_rps` throttling and authenticated scan policies.

#### Phase 2: Empirical Benchmarks & Academic Proof (P1/P2 — Developer Trust)
- Benchmark against OWASP Juice Shop, DVWA, WebGoat, and OWASP Benchmark.
- Publish head-to-head empirical metrics vs Semgrep, Trivy, and Gitleaks (Precision, Recall, False Positive Rate, Scan Speed per 100k LOC, Peak RSS).
- Integrate benchmark regression tests into CI.

#### Phase 3: Zero-Friction Adoption & Distribution (P2)
- Publish multi-arch prebuilt binaries with SHA-256 sums and Cosign signatures.
- Distribute via crates.io, Homebrew core, Docker Hub / GHCR, and GitHub Marketplace Action.
- Implement `aegix init` generating configuration, CI workflows, ignore files, and baseline snapshots.
- Wire all dead configuration fields and implement `aegix mcp --port` TCP listener.
- Pre-commit scan mode: scan only git-changed files with target runtime < 2 seconds.

#### Phase 4: Developer Workflow Integration (P2)
- First-class SARIF upload to GitHub Code Scanning with concise PR comment tables.
- Official VS Code extension providing inline diagnostics and "Fix with Aegix" actions.
- Hardened MCP server: workspace confinement, read-only defaults, user confirmation on patch application.

#### Phase 5: Verified Autonomous Remediation (P2)
- Measure AST patch correctness on a benchmark corpus.
- Guarantee non-destructive syntax-preserving edits with unified diff review.
- Generate valid, runnable regression tests alongside patches.

---

### Definition of Done for "10/10"
- **≥90% Recall & ≤5% False Positive Rate** on public benchmarks with published reproducibility data.
- **Dependency Advisories Never Stale:** Live GHSA sync and OSV polling/canary rollout with resilient offline fallback.
- **Install & First Scan in <60 Seconds:** Prebuilt binaries, zero compiler required.
- **Pre-Commit Scan <2 Seconds:** Incremental scanning of changed files.
- **Zero Open Critical/High Findings:** 100% resolution of self-audit vulnerabilities.
- **Seamless Integrations:** Fully functional SARIF, PR bot, VS Code extension, and hardened MCP server.

### Phase 2.1: Packaging & Universal Distribution
- [ ] **Multi-Architecture Release Binaries:**
  - Automated GitHub Releases for `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin` (M1/M2/M3), and `x86_64-pc-windows-msvc`.
  - SHA-256 checksums (`SHA256SUMS.txt`) and Cosign signatures.
- [ ] **Package Manager Distribution:**
  - Publish CLI to crates.io (`cargo install <new-name>`).
  - Homebrew core formula (`brew install <new-name>`).
  - Official OCI Docker container on GitHub Packages (`ghcr.io`) and Docker Hub.
  - Official GitHub Marketplace Action (`uses: <new-name>/action@v1`).
- [ ] **IDE & Developer Tooling:**
  - Official VS Code extension with real-time inline SARIF diagnostics.
  - Pre-commit hook integration (`.pre-commit-hooks.yaml`).
  - Pull-request comment bot (concise Markdown tables for GitHub / GitLab / Bitbucket).

### Phase 2.2: Empirical Benchmarks & Academic Validation
- [ ] **Vulnerable Target Benchmarks:**
  - Run the platform against standard benchmarks: OWASP Juice Shop, DVWA, WebGoat, and benchmark repos.
- [ ] **Competitive Precision & Recall Whitepaper:**
  - Measure and publish head-to-head empirical metrics vs. Semgrep, Gitleaks, and Trivy:
    - Scan execution speed (wall-clock time across 100k LOC).
    - Peak memory footprint (RSS in MB).
    - Precision, Recall, and False Positive Rate (FPR).

### Phase 2.3: Community & OpenSSF Standards
- [x] **30-Second Terminal Demo:** Clean asciinema / GIF recording showing installation, instant scan, vulnerability discovery, and SARIF output. *(Closed 2026-12-03: added `assets/demo.gif` + 3 working workflow GIFs in `README.md`)*
- [ ] **Documentation Portal:** Comprehensive documentation site with quickstarts, complete rule reference catalog, and CI/CD copy-paste workflows.
- [ ] **Rule Authoring Guide:** Step-by-step documentation on how community contributors can write and submit new YAML declarative rules.
- [ ] **Curated Community Backlog:** Create 20+ `good first issue` tickets for community rule authors.
- [ ] **OpenSSF Best Practices Badge & Scorecard:** Achieve passing $\to$ silver badge from the Linux Foundation Open Source Security Foundation.
- [ ] **Community Support Channels:** Setup project Discord and GitHub Discussions.

### Phase 2.4: Legal, Trademark & Brand Defensibility
- [ ] **Trademark Registration:** File trademark application for the new selected brand name in the US (USPTO), UK, and EU.
- [ ] **Corporate Entity Formation:** Incorporate legal entity (e.g. Delaware C-Corp) to hold intellectual property and manage commercial operations.
- [ ] **Independent 3rd-Party Security Audit:** Commission external audit of the scanner codebase, subprocess runners, and parsers before enterprise production rollouts.

### Phase 2.5: Commercial Strategy & Open-Core Monetization
- [ ] **Open-Core Licensing Boundary:**
  - **Free & Open-Source (Apache 2.0):** CLI scanner, all local scanning engines, MCP AI agent integration, SARIF/JSON outputs, local baseline files.
  - **Commercial Paid Tier (Enterprise SaaS / On-Premise Console):**
    - Centralized multi-repo web dashboard.
    - Single Sign-On (SAML / Okta / Azure AD).
    - Team-level Role-Based Access Control (RBAC).
    - Centralized compliance policy enforcement across orgs.
    - Historical trend analytics and compliance mapping reports.
- [ ] **Compliance Framework Cross-Walks:**
  - Map finding categories to regulatory standards (SOC 2 Type II CC7.1/CC7.2, ISO/IEC 27001 A.12.6, PCI-DSS v4.0 Requirement 6).
- [ ] **Customer Discovery Program:**
  - Conduct 20–30 structured interviews with AppSec leads, CISOs, and Platform/DevOps managers to validate pricing and enterprise features.

---

## 🎯 BUCKET 3: DECEMBER 2026 OPEN-SOURCE LAUNCH & SPONSORSHIP

**Goal:** Ship Aegix **v1.0.0** as a trustworthy, honest, installable open-source security platform by **2026-12-31**, and turn on a sponsorship program that can fund maintenance and the first paid-product experiments.

**Positioning:** Aegix is a deterministic, local-first security platform for source code, dependencies, containers, cloud/IaC, CI/CD, mobile, APIs, and authorized network testing. It runs without an LLM, without a cloud account, and without uploading code. The MCP server is an optional interface for AI agents — the agent is not the brain; the rules, parsers, graph algorithms, and scoring engines are.

**December rule:** Do not start the paid startup product. Ship the open-source project that earns the right to build it. A paid control plane, SSO, compliance packs, and a sales motion belong to 2027. **Trust is worth more than the date: if a P0 is still open on 2026-12-31, delay the launch.**

### 3.0 Capability Documentation: "Aegix Without an Agent"

- [ ] Publish `docs/CAPABILITIES.md` with a command-by-command matrix covering everything Aegix can do with no LLM, no agent, and no network:

  | Capability | Command | What it does today | Current limitation |
  | :--- | :--- | :--- | :--- |
  | SAST | `aegix scan` | Regex rules for SQLi, CMDi, hardcoded secrets, path traversal, weak crypto; inline suppression; baseline; SARIF/JSON | Regex-only; no interprocedural taint in SAST yet |
  | Secret detection | `aegix scan --secrets-only` | Shannon entropy + provider patterns (AWS, GitHub, Stripe, OpenAI, Slack, PEM); masking | No safe liveness verification yet |
  | SCA & SBOM | `aegix audit` | Cargo/npm/Poetry/uv/Pipfile.lock/Go lockfile and pip requirements parsing; package line hints; CycloneDX v1.5 & SPDX v2.3; semver/exact OSV matching; signed advisory bundles (`aegix db`); opt-in OSV.dev sync with timestamped offline cache | No live GHSA sync or automatic polling; only advisory bundle kind has schema validation |
  | Container | `aegix scan --container-only` | Dockerfile linter (8 rules); OCI/tar package discovery | Real OCI layer traversal incomplete |
  | Network recon | `aegix recon` | HMAC scope gate, TCP scan, banner grab, Nmap adapter | TCP connect scan only; Nmap adapter requires the external binary |
  | DAST | `aegix dast` | Security headers, sensitive endpoints, reflection, redirect validation, Nuclei adapter | No authenticated scan policy yet; Nuclei adapter requires the external binary |
  | API | `aegix api` | OpenAPI 3.0/3.1 & Swagger 2.0 lint, contract fuzzing, Schemathesis adapter | Schemathesis adapter requires the external binary; no live spec fetching |
  | Cloud | `aegix cloud` | AWS/GCP/Azure config & IAM posture, CSPM/CIEM rules | Static config analysis; no live cloud API polling |
  | IaC | `aegix iac` | Kubernetes/Helm/Terraform static checks | HCL parser edge cases |
  | Pipeline | `aegix pipeline` | GitHub Actions/GitLab CI audit, SLSA/DSSE parsing, artifact digest checks | DSSE signatures are verified only against a configured trusted keyring |
  | Mobile | `aegix mobile` | APK/IPA, AndroidManifest, Info.plist, entitlements, AXML/binary plist, MASVS/OWASP rules | Static analysis only; no dynamic instrumentation |
  | Threat modeling | `aegix threat` | SARIF → MITRE ATT&CK mapping, STRIDE, Navigator layer export | Quality depends on finding quality |
  | Attack graph | `aegix trace` | In-memory DAG, path risk, Mermaid/JSON/SARIF CodeFlow | Paths only as complete as ingested telemetry evidence |
  | Risk prioritization | `aegix risk` | CVSS × EPSS × reachability; Cargo metadata; call graph; offline EPSS; `--fail-on` | Short-name call resolution |
  | Auto-fix | `aegix fix` | Tokenizer/AST patches, taint analysis, unified diff, test generation | Patches fail closed; no published patch-correctness benchmark yet |
  | Reporting | `aegix report` | Posture score, compliance scorecards, HTML/JSON/terminal dashboard | No PDF export; HTML is escaped but not template-customizable |
  | Distribution | `aegix dist`, `aegix update` | Deterministic archives, manifests, SHA-256/512, Homebrew/Debian/RPM/OCI metadata, atomic self-update with rollback | Signed release pipeline implemented; publish pending |
  | MCP server | `aegix mcp` | 14 tools, JSON-RPC 2.0 stdio, prompts/resources | stdio only; no TCP transport yet |

- [ ] Add a "What Aegix does **not** do" section: no LLM/agent required; no AI reasoning; no live cloud API polling; no live GHSA sync (OSV.dev sync is explicit opt-in); no registry-based OCI layer traversal yet (local tar archives only); DSSE signatures are verified only when a trusted keyring is configured; no malware/AV; no runtime protection; no business-logic flaws; no distributed tracing; no auto-apply without human review.
- [ ] Add an "Agent-optional architecture" diagram showing: CLI / CI / IDE / MCP agent → deterministic engines → SARIF/JSON/HTML.
- [ ] Add a "Local-first data handling" statement: code does not leave the machine by default; network scans require explicit signed scope; telemetry is opt-in.
- [ ] Rewrite the README around the capability matrix and honest limitations; remove stale demo output and stale module-status claims.
- [ ] Add `docs/ARCHITECTURE.md`, `docs/QUICKSTART.md`, `docs/CI.md`, `docs/MCP.md`, `docs/RULES.md`, `docs/LIMITATIONS.md`, `docs/FAQ.md`, `docs/ROADMAP.md`, `docs/SPONSORSHIP.md`.
- [ ] Add migration guides: Semgrep → Aegix, Trivy → Aegix, Gitleaks → Aegix, and baseline/suppression import.
- [ ] Add a reproducible demo repository and a 3-minute demo video/GIF that shows a real scan, a real finding, SARIF export, and a real fix diff.

### 3.1 December Release Gate — Must-Have Security

- [ ] Close **C1–C4** from Phase 2.0:
  - [x] Mandatory `--scope` + HMAC verification inside every network engine; local unverified testing only behind an explicit `--allow-localhost-unverified` flag. *(Closed 2026-12-03 in `f2c6668`)*
  - [x] Canonicalize and confine OpenAPI `$ref` resolution; bound all spec reads. *(Closed 2026-12-03 in `986cc94`)*
  - [x] Expand bogon filtering to RFC 1918, CGNAT `100.64.0.0/10`, Alibaba IMDS `100.100.100.200`, IPv6 ULA `fc00::/7`, 6to4; fail closed on redirects. *(Closed 2026-12-03 in `f2c6668`)*
  - [x] Confine MCP tool paths to workspace roots; read-only by default; explicit confirmation for writes. *(Closed 2026-12-03 in `98d2af6`)*
- [ ] Close **H5–H11** from Phase 2.0 (all High findings now closed):
  - [x] DSSE/SLSA signature verification or fail-closed "unverified" status. *(Closed 2026-12-03 in `e7b9568`)*
  - [x] Hard allocation ceilings for ZIP/AXML/chunk headers. *(Closed 2026-12-03 in `c89bf7e`)*
  - [x] Subprocess environment scrubbing and correct TLS flag mapping. *(Closed 2026-12-03 in `846bf82`)*
  - [x] Contextual HTML escaping in all reports. *(Closed 2026-12-03 in `0811da9`)*
  - [x] Correct fix synthesizers; disable unsafe auto-fixes until proven. *(Closed 2026-12-03)*
  - [x] Ground graph edges in real call/data-flow evidence; map `CG-*` IDs correctly. *(Closed 2026-12-03)*
  - [x] Fail-closed DNS pinning; validate every port; include `authorized_ports` in HMAC signatures. *(Closed 2026-12-03 in `f2c6668`)*
- [x] Fix suppression/baseline collisions, symlink escapes, unbounded readers, and UTF-8 boundary panics from Phase 2.0. *(Closed 2026-12-04 in `8a43a05`)*
- [x] Add paired known-bad/known-good regression fixtures for every security rule and every P0 fix.
  - SAST: 5/5 built-in rules in `tests/fixtures/rule-matrix/sast`; known-bad files assert an exact rule set, known-good files assert zero findings.
  - Secret: 8/8 built-in rules in `tests/fixtures/rule-matrix/secrets`; each provider fixture triggers exactly its rule, placeholders produce zero findings.
  - Container: 8/8 Dockerfile rules in `tests/fixtures/rule-matrix/container`.
  - DAST headers: 7/7 header rules in `tests/fixtures/rule-matrix/dast/headers`; exposure and reflection checks keep their paired mock-server positive/negative tests.
  - P0/P1 fixes keep their dedicated regression suites (scope gates, `$ref` containment, bogon filtering, MCP confinement, DSSE, archive caps, subprocess environment, HTML escaping, baseline/symlink/transport/sanitizer hardening).
- [x] Add `cargo-fuzz` smoke targets for Cargo.lock, npm lock, Dockerfile, and OCI tar parsing.
  - `fuzz/` contains eight `libfuzzer-sys` targets (`fuzz_cargo_lock`, `fuzz_npm_lock`, `fuzz_dockerfile`, `fuzz_oci_tar`, `fuzz_hcl`, `fuzz_plist`, `fuzz_openapi`, `fuzz_yaml`).
  - `.github/workflows/fuzz-smoke.yml` runs each target for 60 seconds on pushes, pull requests, and manual dispatch.
  - The fuzz crate is checked on stable locally; the CI job installs nightly and `cargo-fuzz` before running the smoke pass.
- [x] Run `cargo audit` and `cargo deny` in CI; add license audit.
  - `.github/workflows/supply-chain.yml` runs both checks on pushes, pull requests, and a weekly schedule.
  - `deny.toml` denies yanked crates, unknown registries, unknown git sources, and unapproved licenses; workspace-inherited dependencies are allowed because they are pinned in the root manifest.
  - The `chrono` and `serde_yaml` migrations landed in v1.1; `cargo audit`
    reports no advisories and `deny.toml` no longer needs an ignore list.
- [x] Reconcile `README.md`, `SECURITY_MODEL.md`, and `SECURITY.md` with the actual code. Remove every claim the code does not enforce.
  - README now states SHA-256 / `logicalLocationTokenHash/v2` fingerprints, current scan output, and the completed P0/P1 status.
  - SAST and secret rule automata are bounded to 1 MiB, matching the threat model.
  - Security response targets are described as best-effort, and stale P0 limitations were removed from the capability table.
- [x] Dogfood `aegix scan .` in CI and upload SARIF; exclude intentional vulnerable fixtures from the release gate.
  - `.github/workflows/dogfood.yml` scans production source, uploads SARIF, and uses a reviewed baseline for intentional test/documentation fixtures.
  - `tests/fixtures/dogfood/README.md` explains every baseline entry and how to regenerate it after review.
- [x] Publish a short "self-audit and fixes" document with the open findings, fixes, and remaining risks.
  - `SECURITY_AUDIT.md` records the closed C1–C4 / H5–H11 / P1 findings, verification commands and results, accepted risks, and the release recommendation.
  - The document is linked from `README.md` and `SECURITY.md`.

### 3.2 December Release Gate — Packaging & Adoption

- [x] `aegix init` generates config, CI workflow, `.gitignore` entry, and baseline; refuses overwrites without `--force` and refuses symlink writes.
- [x] One-line install for Linux, macOS, and Windows x86_64 (`install.sh` and `install.ps1`) with checksum verification and optional Cosign verification. *Implemented; Windows installer smoke-tested in CI.*
- [ ] GitHub Releases with signed binaries, `SHA256SUMS.txt`, and an SBOM for Aegix itself. *Workflow implemented; publish pending.*
- [ ] Distroless, non-root Docker image published to GHCR.
- [x] `cargo install` path verified with `cargo install --path crates/aegix-cli --locked`.
- [x] Cross-platform CI builds: Linux x86_64/aarch64, macOS x86_64/aarch64, and Windows x86_64 (`x86_64-pc-windows-msvc`) on `windows-latest`, including Windows unit/integration tests and archive packaging. *Windows quality gate and release matrix entry implemented.*
- [ ] Shell completions and man page. *Deferred to v1.1; not required for the security gate.*
- [x] `aegix --version`, `--help`, and every subcommand help text reviewed for accuracy. *Top-level help and the primary workflows were corrected to match behavior.*
- [x] A clean, 5-minute quickstart that works from a fresh repository. *`aegix init` plus `aegix scan .` verified in an empty git repository; published install path pending.*
- [ ] A public status page and changelog. *Changelog ships; a hosted status page is deferred because v1.0.0 has no hosted service.*

### 3.3 December Release Gate — Trust & Supply Chain

- [x] `security.txt`, coordinated disclosure policy, and a CVE/security-advisory process.
- [ ] Signed releases (Cosign or minisign) and SLSA provenance for Aegix artifacts. *Workflow implemented; publish pending.*
- [x] Reproducible build instructions (`REPRODUCIBLE_BUILDS.md`) and a CI reproducibility check. *CI run pending push.*
- [x] OpenSSF Scorecard workflow. *Badge application pending a public push.*
- [ ] Start an independent penetration test; publish the summary when complete. *Scheduled for January 2027; cannot be completed in December.*
- [x] Add a `TRADEMARK.md` policy for forks and a clear Apache 2.0 / commercial boundary.
- [x] Add `GOVERNANCE.md`, `MAINTAINERS.md`, and a release cadence.
- [x] Add issue/PR templates, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, and DCO enforcement.
- [x] Add `FUNDING.yml` and sponsor acknowledgments.

### 3.4 December Release Gate — Sponsorship

- [ ] Launch GitHub Sponsors with tiers:
  - Supporter — $5/month: name in `SPONSORS.md`.
  - Backer — $25/month: name + priority issue triage.
  - Sponsor — $100/month: logo + monthly roadmap update.
  - Gold — $500/month: logo, quarterly call, early access to release candidates.
  - Platinum — $2,000/month: logo, dedicated onboarding, roadmap input, security advisory preview.
- [ ] Launch Open Collective (or a transparent equivalent) for public budget tracking.
- [x] Write `SPONSORSHIP.md`: why fund Aegix, use of funds, goals, benefits, and the "no pay-to-play" policy.
- [ ] Create a one-page corporate sponsor deck and a 10-slide version.
- [ ] Funding goal: **$2,000–$5,000/month** initially; target 20 individual sponsors + 2 corporate sponsors.
- [ ] Budget split: 40% maintenance, 25% security audits, 15% docs/community, 10% infrastructure, 10% bounties.
- [ ] Sponsor policy: sponsors do not get to weaken rules, suppress findings, or influence security verdicts; disclose all sponsors.
- [ ] Publish a monthly public update: shipped, fixed, blocked, spent, next.
- [ ] Apply to relevant grants: OpenSSF, Sovereign Tech Fund, NLnet/NGI Zero, GitHub Accelerator, and regional FOSS funds where eligible.
- [ ] Reach out to 20 corporate sponsors: AI coding tool vendors, cloud providers, security consultancies, and companies already using Aegix.
- [x] Add a `SPONSORS.md`, README sponsor badge, and a "Sponsor Aegix" section in the docs.

### 3.5 December Release Gate — Community

- [ ] Open Discord and GitHub Discussions.
- [ ] Create 20+ `good first issue` tickets with clear scope and acceptance criteria.
- [ ] Write a rule-authoring guide and a "write your first rule" tutorial.
- [ ] Hold a monthly community call; publish notes.
- [ ] Publish a launch blog post and a technical deep-dive.
- [ ] Submit talks to BSides/OWASP/security meetups.
- [ ] Create a contributor ladder: contributor → reviewer → maintainer.
- [ ] Add a "security research" section for responsible disclosure and safe harbor.
- [ ] Add a public roadmap with voting, without promising dates you cannot keep.
- [ ] Target 3 external contributors by 2026-12-31 (stretch).

### 3.6 December Release Gate — Launch

- [x] Tag `v1.0.0` and `v1.0.1` with signed release notes and verified assets.
- [ ] Publish a simple landing page: pitch, demo, install, docs, sponsors, security policy.
- [ ] Launch on Hacker News, Reddit (`r/rust`, `r/netsec`, `r/cybersecurity`), X/LinkedIn, and relevant Discord/Slack communities.
- [ ] Publish the 3-minute demo video and GIF.
- [x] Publish a short reproducible benchmark (not the full competitive benchmark): scan speed, memory, and detection on the fixture corpus. See `BENCHMARK.md`.
- [x] Publish a "What Aegix is / is not" page to prevent overclaiming. See `WHAT_AEGIX_IS.md`.
- [ ] Stretch: MCP registry listing, Homebrew core, VS Code extension alpha, GitHub App beta.

### 3.7 Definition of Done for 2026-12-31

- [x] `v1.0.0` and `v1.0.1` tagged, signed, and reproducible.
- [ ] All P0 issues closed; no known critical/high self-audit findings.
- [x] 443+ tests pass; `cargo fmt --check` and `cargo clippy -- -D warnings` clean.
- [x] `cargo audit` / `cargo deny` clean (the `serde_json` advisories are fixed in `v1.0.1`).
- [x] Fuzz smoke targets run in CI.
- [ ] Install → first scan in under 5 minutes on Linux and macOS.
- [ ] Demo video, GIF, and demo repo published.
- [ ] README and SECURITY_MODEL contain no claims contradicted by code.
- [ ] Sponsorship live with at least 10 sponsors or $1,000/month (minimum viable signal).
- [ ] Discord/Discussions active; 20+ good first issues published.
- [ ] OpenSSF Scorecard passing; Best Practices badge application submitted.
- [ ] Launch post published.
- [ ] No paid features, no pricing page, no enterprise sales motion yet.

### 3.8 Explicitly Deferred to 2027

- [ ] Paid control plane, SSO/SAML, RBAC, compliance evidence packs, air-gapped license service.
- [ ] Design partner program, pricing page, Stripe billing, sales collateral.
- [ ] SOC 2 Type I/II, ISO 27001, FedRAMP.
- [ ] Full competitive benchmark and independent audit completion.
- [ ] Cloud dashboard, multi-tenancy, MSSP mode.
- [ ] GitHub App, VS Code/JetBrains extension, MCP gateway (stretch only in December).
- [ ] Any auto-apply fix behavior without human approval.

### 3.9 December Week-by-Week Plan

- [ ] **Week 1 (Dec 3–9):** Close C1–C4 and H8; reconcile docs; add regression fixtures; cut `v0.9.1`.
- [ ] **Week 2 (Dec 10–16):** Close H5–H7 and H9–H11; packaging, install, `aegix init`, demo; cut `v0.9.2`.
- [ ] **Week 3 (Dec 17–23):** Docs, trust assets, sponsorship pages, community setup, benchmark, landing page; cut `v1.0.0-rc1`.
- [ ] **Week 4 (Dec 24–31):** Launch, sponsor outreach, `v1.0.0`, retrospective, publish January roadmap.
- [ ] If a P0 slips, move the launch date. Do not ship a security tool with known P0s.

### 3.10 Definition of Done for Every Feature

No feature is "done" because it compiles. Every feature must ship as a vertical slice:

- [ ] Code + unit tests + integration test.
- [ ] A known-bad fixture (true positive) and a known-good fixture (true negative).
- [ ] CLI help text, docs page, and a copy-paste example.
- [ ] Security review against `SECURITY_MODEL.md`; no new unbounded read, allocation, or subprocess path.
- [ ] No new `unwrap()`/`expect()` on untrusted input.
- [ ] Bounded memory and time; explicit limits for attacker-controlled sizes.
- [ ] SARIF/JSON output remains valid and deterministic.
- [ ] Changelog entry and release note.
- [ ] Demo command or screenshot for the launch/docs.
- [ ] No claim in the README that the feature does not actually enforce.
- [ ] If it touches network, MCP, archives, HTML, or subprocesses: a regression test for the abuse case.

---

## 🚀 BUCKET 4: POST-LAUNCH STARTUP & PAID PRODUCT (2027)

**Thesis:** The open-source project earns trust and distribution. The paid product sells the workflow a team cannot build for itself: agent governance, policy, audit, compliance evidence, and support. Do not sell "21 modules." Sell one urgent outcome.

### 4.0 Wedge & Positioning

- [ ] Choose the primary wedge: **AI-agent security control plane** (recommended for speed) or **air-gapped AppSec for regulated/defense** (higher ACV, longer cycle).
- [ ] Write a one-page positioning doc: ICP, buyer, champion, pain, alternatives, why now, differentiation, one-sentence pitch.
- [ ] Recommended pitch: "Aegix is the security control plane for AI coding agents: it blocks secrets and dangerous actions, scans every agent-written diff, and gives security teams an audit trail."
- [ ] Conduct 20 buyer interviews before writing another engine.
- [ ] Validate pricing with 5 paid design partners before publishing a pricing page.
- [ ] Keep the 21 modules as the engine room; the paid pitch stays narrow.

### 4.1 Paid Workflow Features (Beyond TODO Phase 2.5)

- [ ] **MCP gateway / policy engine:** allow/deny tools, paths, domains, commands; per-repo policy; versioned policy-as-code.
- [ ] **Secret redaction proxy:** redact credentials from tool outputs before the model sees them; log what was redacted.
- [ ] **MCP server inventory & risk scan:** discover configured MCP servers, score permissions, detect prompt-injection/tool-poisoning patterns, enforce allowlists.
- [ ] **Agent audit log:** who/what/when, policy decisions, blocks, redactions, findings; SIEM export; retention controls.
- [ ] **PR risk budget:** no new critical/high, no new secrets, no new reachable vulnerabilities; exceptions with owner and expiry.
- [ ] **Fix verification:** apply patch in a sandbox, run tests, open a PR with diff and results; never auto-apply to main.
- [ ] **Compliance evidence packs:** SOC 2, ISO 27001, PCI DSS, DORA, NIS2 mapping with evidence, retention, auditor view.
- [ ] **Air-gapped license and update service:** signed license files, offline bundles, mirror support, no phone-home.
- [ ] **Team dashboard:** multi-repo posture, trends, ownership routing (CODEOWNERS), SLA aging, exceptions.
- [ ] **SSO/SAML, RBAC, audit retention, API/webhooks, Jira/Linear/Slack integrations.**
- [ ] **Support/SLA:** 24×5, P1 response target, onboarding, quarterly review, named contact.
- [ ] **Customer value dashboard / ROI report:** secrets blocked, vulns fixed, MTTR, audit hours saved.

### 4.2 Packaging & Pricing Hypotheses

- [ ] Free / Community: local CLI, scanners, SARIF, community rules, individual use.
- [ ] Team: MCP gateway, policy packs, secret redaction, audit log (30 days), GitHub App, PR gate, Slack, email support; hypothesis **$25–35/dev/month annual**.
- [ ] Business: SSO/SAML, RBAC, 1-year audit retention, compliance evidence, custom policies, priority support; hypothesis **$55–75/dev/month annual**.
- [ ] Enterprise: on-prem/air-gapped, offline updates, custom rules, SLA, TAM, DPA, security review; hypothesis **$25k–$75k+/year**.
- [ ] Design partner: paid pilot, weekly onboarding, co-designed policy packs, case study; hypothesis **~$1k/month for 6 months**.
- [ ] Test pricing with 10–20 interviews; do not publish until at least 5 buyers say yes.
- [ ] Add Stripe billing, annual invoicing, purchase orders, and reseller support.
- [ ] Add signed license keys for self-hosted/air-gapped deployments; no phone-home requirement.
- [ ] Keep the open-source core genuinely useful; charge for governance, audit, compliance, air-gap, and support.
- [ ] Add a trademark policy so forks cannot use the Aegix brand.

### 4.3 Trust & Enterprise Readiness

- [ ] Independent penetration test; publish a summary.
- [ ] SOC 2 Type I, then Type II; ISO 27001 only if the ICP demands it.
- [ ] Trust center: `security.txt`, disclosure policy, subprocessors, DPA, status page, incident-response plan.
- [ ] Cyber/E&O insurance; liability terms that match the product's risk.
- [ ] Pre-answered customer security questionnaire (CAIQ/SIG-style).
- [ ] Data handling: local-first, no code upload by default, opt-in telemetry, encryption, retention/deletion.
- [ ] Export control and sanctions review if selling air-gapped/gov.
- [ ] CVE/CNA process or partner; bug bounty.
- [ ] Business continuity, backups, and disaster recovery.
- [ ] Human-approved, PR-based, tested, reversible fixes only; never silent auto-apply.

### 4.4 Adoption & Distribution

- [ ] One-line install on every supported platform; `aegix init`.
- [ ] Real GitHub App: checks, annotations, PR comments, status gates, multi-tenant webhooks.
- [ ] VS Code/JetBrains extension with inline diagnostics and "fix with Aegix."
- [ ] MCP registry listing and one-click install for Claude, Cursor, and similar agents.
- [ ] Homebrew core, Docker Hub, GHCR, crates.io, GitHub Marketplace Action.
- [ ] Migration guides/importers for Semgrep, Trivy, Gitleaks, and existing baselines.
- [ ] Docs site, status page, changelog, deprecation policy.
- [ ] Support channels: Slack/Discord, email, SLA for paid users.

### 4.5 Proof & Sales Assets

- [ ] Public reproducible benchmark: precision, recall, false-positive rate, scan speed, peak RSS, per-rule quality.
- [ ] Verified-fix corpus: patch correctness, tests passing, no regressions.
- [ ] Case studies with numbers: secrets blocked, vulnerabilities fixed, MTTR reduced, audit-prep hours saved.
- [ ] ROI calculator and customer value dashboard.
- [ ] "Aegix Verified" badge (optional, only if kept honest).
- [ ] 5-minute demo, security whitepaper, comparison pages, migration guide.
- [ ] Three killer demos: credential read blocked/redacted; SQLi PR gate with fix; audit log of every agent action.

### 4.6 Go-to-Market

- [ ] ICP: mid-market SaaS, 100–1,000 employees, 50–300 engineers, adopting AI coding tools, facing SOC 2/ISO pressure.
- [ ] Champion: staff/platform engineer. Buyer: Head of AppSec or CISO.
- [ ] 5–10 paid design partners, 90 days, weekly calls, logo rights, case study.
- [ ] Channels: GitHub Marketplace, MCP registry, Homebrew, Docker Hub, VS Code Marketplace, Hacker News, security conferences, SEO/content, podcasts, AI coding tool vendors, MSSPs, cloud marketplaces.
- [ ] Content/SEO: "MCP security," "AI agent guardrails," "air-gapped SAST," "Semgrep/Trivy alternative."
- [ ] Outbound to 100 targeted accounts, not spray-and-pray.
- [ ] Product-led bottom-up plus sales-assisted expansion.
- [ ] Price from day one; no free pilots.
- [ ] Sales assets: demo, trust center, security whitepaper, migration guide, comparison pages, ROI calculator.

### 4.7 Startup Operations

- [ ] Entity, trademark, domain, brand email.
- [ ] Terms, privacy policy, DPA, EULA, acceptable use, export control.
- [ ] Cyber/E&O insurance, accounting, Stripe/invoicing, GST/VAT.
- [ ] CRM, support tooling, status page, docs.
- [ ] Metrics: activation, weekly active seats, trial → paid, ARPA, NRR, churn, CAC payback, FP rate, p95 scan time, findings fixed.
- [ ] First hires: detection engineer, then DevRel/sales engineer; advisors: AppSec leader, AI-infra founder.
- [ ] Fundraising narrative: "security control plane for AI agents," not "all-in-one scanner."
- [ ] Liability: human-approved fixes, PR-based, tested, reversible; terms cap liability.

### 4.8 Feature-by-Feature Build Order

| Order | Deliverable | Exit criteria |
| :---: | :--- | :--- |
| 1 | P0 security closure + regression tests | No known critical/high self-audit findings |
| 2 | Honest docs + capability matrix + install + signed v1.0 | 5-minute activation; no overclaims |
| 3 | Sponsorship + community launch | 10+ sponsors or $1k/month; active Discord |
| 4 | MCP gateway + policy + redaction + audit log | 5 paid design partners using it weekly |
| 5 | PR risk budget + exceptions + GitHub App | 3 teams gate every PR with Aegix |
| 6 | MCP inventory + compliance evidence | First compliance-driven deal |
| 7 | Fix verification + air-gapped license | First air-gapped pilot |
| 8 | Dashboard + SSO/RBAC + billing | First self-serve paid team |
| 9 | Public benchmark + case studies | 3 publishable case studies |
| 10 | Paid launch | First 10 paying customers; first $10k MRR |

### 4.9 What Not to Build Yet

- [ ] "All-in-one" paid pitch or a 21-module sales deck.
- [ ] Cloud dashboard before 5 paid design partners.
- [ ] SSO/RBAC before 10 paying customers.
- [ ] Rule-count race; compete on signal quality.
- [ ] FedRAMP, multi-tenant MSSP mode, or a mobile app before the core paid workflow works.
- [ ] Custom LLM or "AI brain" features before deterministic detection is trusted.
- [ ] Auto-apply fixes without human approval.
- [ ] Free team features that give away the paid workflow.
- [ ] Any claim that Aegix replaces a full AppSec program.

### 4.10 Sponsorship-to-Startup Boundary

- [ ] Sponsorship funds maintenance, security audits, docs, community, and infrastructure — not proprietary sales.
- [ ] Keep the open-source core Apache 2.0; never paywall security fixes.
- [ ] Sponsors get recognition and input, not control over findings or rules.
- [ ] Publish the budget and roadmap monthly.
- [ ] Transition plan: sponsored OSS project → commercial company with a separate paid product and clear boundary.
- [ ] If sponsorship revenue exceeds maintenance costs, publish how the surplus is allocated (audits, bounties, docs, infrastructure, reserve).
