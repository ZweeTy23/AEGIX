# Aegix Self-Audit — December 2026

**Status:** pre-1.1.1 self-assessment

**Date:** 2026-12-18
**Scope:** the Rust workspace in this repository, including the `aegix` CLI, the
MCP server, all scanning engines, parsers, report generators, and CI workflows.

This document records what was reviewed, what was fixed, what remains open, and
what the project does **not** claim. It is a maintainer self-audit, not an
independent penetration test or a certification.

---

## 1. Method

The audit combined five kinds of evidence:

1. **Manual review** of every trust boundary: untrusted source trees, lockfiles,
   Dockerfiles, OCI tar archives, OpenAPI documents, SARIF input, CI workflow
   files, mobile archives, and remote HTTP responses.
2. **Adversarial regression tests** for each finding, including paired
   known-bad / known-good fixtures under `tests/fixtures/rule-matrix/`.
3. **Parser fuzz smoke targets** for Cargo.lock, npm lockfiles, Dockerfiles,
   OCI tar streams, Terraform HCL, plist/entitlements, OpenAPI, and the four
   YAML-consuming engines (`fuzz/`).
4. **Supply-chain checks** with `cargo-audit` and `cargo-deny`, plus a license
   and source policy in `deny.toml`.
5. **Dogfooding**: Aegix scans its own production source in CI and uploads SARIF
   to GitHub Code Scanning.

The audit focused on the scanner as an attack surface, not only on the quality
of its detections. A scanner that runs with repository access in CI must fail
closed when input is malformed, oversized, or hostile.

---

## 2. Findings closed

### 2.1 Critical findings

| ID | Finding | Resolution |
| :--- | :--- | :--- |
| C1 | Network engines could run without a verified scope | Scope HMAC is mandatory in recon and DAST; loopback testing requires the explicit `--allow-localhost-unverified` escape hatch. |
| C2 | OpenAPI `$ref` resolution could escape the spec directory or read unbounded data | References are canonicalized and confined to the spec root; all reads are bounded. |
| C3 | DNS rebinding and incomplete bogon filtering | Pre-flight resolution, atomic IP pinning, fail-closed redirect validation, RFC 1918 / CGNAT / link-local / ULA / cloud-metadata rejection. |
| C4 | MCP tools could read or write outside the workspace | Every path is canonicalized and confined to the workspace root; writes are opt-in and read-only is the default. |

### 2.2 High findings

| ID | Finding | Resolution |
| :--- | :--- | :--- |
| H5 | SLSA / DSSE provenance was parsed but not cryptographically verified | DSSE envelopes are verified against a configured trusted keyring; unverified provenance fails closed. |
| H6 | Archive headers could drive unbounded allocations | ZIP, AXML, and OCI chunk headers have hard allocation ceilings and bounded streaming readers. |
| H7 | Subprocesses inherited credentials and TLS flags were mapped incorrectly | Child environments are scrubbed; TLS-related flags are mapped explicitly. |
| H8 | HTML reports could execute injected markup | All report fields are contextually escaped, including finding text and file paths. |
| H9 | AST remediation could emit unsafe or syntactically invalid patches | Patches fail closed; unsupported constructs are left unchanged instead of guessed. |
| H10 | Attack-path edges could be asserted without evidence | Graph edges require shared locations, endpoints, or explicit asset references; unverified edges are pruned. |
| H11 | Redirect hops could escape DNS pinning and port scope | Every hop is re-resolved and re-validated; `authorized_ports` is covered by the scope HMAC. |

### 2.3 Systemic P1 hardening

The P1 pass closed the remaining trust issues found after the critical and high
findings:

- suppression and baseline fingerprint collisions;
- symlink escapes in scan targets and file readers;
- unbounded readers in SARIF, baseline, and configuration input;
- UTF-8 boundary panics in text processing;
- transport, archive, and network size and time bounds;
- Kubernetes, IAM, and HCL metadata evasion;
- supervisor shutdown and process-group safety;
- scoring and graph truncation behavior;
- terminal and Markdown control-character sanitization;
- MCP false-assurance paths that reported success without doing the work.

Every fix has a regression test. The paired rule matrix asserts exact rule IDs
for known-bad inputs and zero findings for known-good inputs.

---

## 3. Verification results

Run from the repository root on 2026-12-18:

| Check | Command | Result |
| :--- | :--- | :--- |
| Formatting | `cargo fmt --all --check` | pass |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | pass |
| Tests | `cargo test --workspace` | 526 passed, 0 failed, 2 ignored |
| Advisories / licenses / bans / sources | `cargo deny check` | pass |
| RustSec audit | `cargo audit` | no vulnerabilities or unmaintained-dependency notices |
| Rule fixtures | `cargo test -p aegix-sast -p aegix-secret -p aegix-container -p aegix-dast --test fixture_matrix_test` | pass |
| Dogfood | `aegix scan . --exclude tests --exclude target --exclude fuzz --no-container --baseline tests/fixtures/dogfood/aegix-self.baseline.json` | 0 new findings, 44 reviewed baseline entries suppressed |
| Release archive | `aegix dist build`, `aegix dist manifest`, `aegix dist verify` | archive, manifest, and SHA-256 verification pass |
| Container image | `podman build`, then `podman run --rm aegix --version` and a mounted-fixture scan | builds; runs as UID 65532; prints the version; scan finds the expected 6 alerts |
| `cargo install` | `cargo install --path crates/aegix-cli --locked` | installs `aegix 1.0.0` and runs |
| Fresh-repository quickstart | `aegix init`, then `aegix scan .` in a new git repository | creates all four files; scan completes without configuration |
| Installer syntax | `sh -n install.sh` | pass (release download path not exercised until publish) |
| Reproducibility | two clean Linux musl builds compared with `sha256sum` and `cmp` | byte-identical |
| Workflow actions | every `uses:` in `.github/workflows` pinned to a commit SHA; Dependabot updates weekly | pass |

The fuzz targets compile locally and a CI workflow runs each for 60 seconds.
They have not yet run long enough to make a coverage claim.

### 3.1 Published v1.0.0 verification

Tag `v1.0.0` points to `478bdbbc8f565115df521cdd5cc23fb57b5c84a7`. The GitHub
Release was published on 2026-12-06 at
<https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.0.0>. These checks were
run against the downloaded release assets, not a local build:

| Check | Command | Result |
| :--- | :--- | :--- |
| Release assets | GitHub Releases API | 9 assets: 4 target archives, CycloneDX SBOM, release manifest, `SHA256SUMS.txt`, and two Sigstore bundles |
| Checksums | `sha256sum -c SHA256SUMS.txt` | all 6 listed assets OK |
| Manifest | `aegix dist verify --manifest release-manifest.json .` | 4 archives verified; platform `1.0.0`, commit `478bdbb` |
| Archive contents | `tar -tzf` and extraction | binary at archive root plus `LICENSE`, `README.md`, `CHANGELOG.md` in every archive |
| Binary formats | `file` | static-pie Linux x86_64, static Linux aarch64, Mach-O arm64, Mach-O x86_64 |
| Version | `aegix --version` | `aegix 1.0.0` |
| Checksum signature | `cosign verify-blob --bundle SHA256SUMS.txt.sigstore.json ...` | verified against `release.yml@refs/tags/v1.0.0` |
| Manifest signature | `cosign verify-blob --bundle release-manifest.json.sigstore.json ...` | verified against the same workload identity |
| SLSA provenance | `cosign verify-blob-attestation --type https://slsa.dev/provenance/v1 ...` | verified; statement covers all 5 packaged assets |
| SBOM | CycloneDX JSON inspection | spec 1.5, 255 components |
| Installer | `install.sh` with `AEGIX_VERSION=1.0.0` | downloaded, checksum-verified, Cosign-verified, installed `aegix 1.0.0` |
| Container | `podman run ... --version` and mounted-fixture scan | digest `sha256:8555538f83135a09fc814a6d2c779ed35747330f681a39303329f4078a3c88b6`, revision `478bdbb`, scan finds the expected 6 alerts |

The container image is tagged `v1.0.0` and `latest` at the digest above. The
release job built it from the same commit as the archives.

### 3.2 v1.0.1 pre-release checks

Run on `main` on 2026-12-07 after the correctness and dependency patch:

| Check | Command | Result |
| :--- | :--- | :--- |
| Formatting | `cargo fmt --all --check` | pass |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | pass |
| Tests | `cargo test --workspace` | 443 passed, 0 failed |
| RustSec audit | `cargo audit` | no vulnerabilities (`serde_json` 1.0.157) |
| Advisories / licenses / bans / sources | `cargo deny check` | pass |
| Dogfood | full self-scan with the reviewed baseline | 0 new findings |
| Dashboard | rendered `aegix report` output | every row 80 columns with ANSI enabled |

### 3.3 Published v1.0.1 verification

Tag `v1.0.1` points to `74f679333fe4d4ab75df16e006f0f59f542a3a1a`. The GitHub
Release was published on 2026-12-07 at
<https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.0.1>. These checks were
run against the downloaded release assets:

| Check | Command | Result |
| :--- | :--- | :--- |
| Release assets | GitHub Releases API | 9 assets: 4 target archives, CycloneDX SBOM, release manifest, `SHA256SUMS.txt`, and two Sigstore bundles |
| Checksums | `sha256sum -c SHA256SUMS.txt` | all 6 listed assets OK |
| Manifest | `aegix dist verify --manifest release-manifest.json .` | 4 archives verified; platform `1.0.1`, commit `74f6793` |
| Archive contents | `tar -tzf` and extraction | binary at archive root plus `LICENSE`, `README.md`, `CHANGELOG.md` in every archive |
| Binary formats | `file` | static-pie Linux x86_64, static Linux aarch64, Mach-O arm64, Mach-O x86_64 |
| Version | `aegix --version` | `aegix 1.0.1`; `aegix mcp --port` is rejected |
| Checksum signature | `cosign verify-blob --bundle SHA256SUMS.txt.sigstore.json ...` | verified against `release.yml@refs/tags/v1.0.1` |
| Manifest signature | `cosign verify-blob --bundle release-manifest.json.sigstore.json ...` | verified against the same workload identity |
| SLSA provenance | GitHub attestations API, then `cosign verify-blob-attestation --type https://slsa.dev/provenance/v1 ...` | verified; statement covers all 5 packaged assets |
| SBOM | CycloneDX JSON inspection | spec 1.5, 256 components |
| Installer | `install.sh` with `AEGIX_VERSION=1.0.1` and Cosign on `PATH` | downloaded, checksum-verified, Cosign-verified, installed `aegix 1.0.1` |
| Container | `podman pull`, `podman image inspect`, and a mounted-fixture scan | digest `sha256:efd4b74d5b10560ac789c2f96b74507bc9044f89f2a99a2b0841fc03de351442`, revision `74f6793`, version `v1.0.1`, scan finds the expected 6 alerts |

The container image is tagged `v1.0.1` and `latest` at the digest above. The
release job built it from the same commit as the archives.

### 3.4 v1.1.0 remediation batch (unreleased)

A static review of `9b43b4c` on 2026-12-09 found 2 High, 6 Medium, 3 Low, and
1 Informational issue. All twelve were fixed on `main` with regression tests:

| Area | Findings | Resolution |
| :--- | :--- | :--- |
| Scope and external runners | AEGIX-01, 02, 06, 07, 08, 09 | DNS-label wildcard matching; malformed/inverted validity windows fail closed; Schemathesis honours dry-run, the destructive-method gate, `--max-rps`, and current 4.x flags; credential headers are redacted from logs; cross-origin redirects are not followed; Nuclei and Schemathesis traffic is confined behind a loopback scope proxy that re-resolves and validates every address. |
| Untrusted parsers | AEGIX-03, 04, 12 | HCL block depth and XML plist nesting are capped before parsing; fuzz targets now cover HCL, plist/entitlements, and OpenAPI in the CI smoke matrix. |
| Filesystem, CI, and supply chain | AEGIX-05, 10, 11 | Generated MCP test paths reject symlinked components; the `aegix init` workflow pins every action to a commit SHA and fetches `install.sh` from the immutable release tag; `chrono` is replaced by `time` and `serde_yaml`/`unsafe-libyaml` by `serde_norway`/`unsafe-libyaml-norway`, leaving no advisory ignores. |

Verification on `main`: `cargo fmt --all --check`, `cargo clippy --workspace
--all-targets -- -D warnings`, `cargo test --workspace`, `cargo audit`,
`cargo deny check`, and the dogfood scan all pass. A SARIF conformance defect
found during this verification (a non-schema `confidence` result property that
made GitHub reject every upload containing findings) was also fixed. This
remains a self-review plus targeted proofs-of-concept, not an independent
penetration test.

### 3.5 v1.1.0 whole-codebase review (unreleased)

A second static review of all 21 crates (about 57,000 lines) on 2026-12-10
confirmed six findings and one hardening note. Every item was fixed on `main`
and has a regression test; the original proofs-of-concept were rerun against
the fixed binary.

| ID | Finding | Resolution |
| :--- | :--- | :--- |
| AEGIX-13 | A repository-supplied `.cargo/config.toml` could redirect `build.rustc` and execute code during `cargo metadata`; the old guard matched substrings and missed tab-separated keys. | `cargo metadata` is skipped whenever `.cargo/config` or `.cargo/config.toml` exists from the manifest root up to the repository boundary (first `.git`). `RUSTUP_TOOLCHAIN` and `RUSTUP_AUTO_INSTALL` are pinned for the child, and the pure-Rust fallback is used. |
| AEGIX-14 | Unbounded YAML alias expansion aborted the API, cloud, IaC, and pipeline engines (SIGABRT) on a small input. | A shared bounded-YAML module charges every expanded scalar, sequence, and mapping node against a 2,000,000-node budget and bounds multi-document streams. All four engines route untrusted YAML through it; a fuzz target and corpus seed cover the path. |
| AEGIX-15 | An auto-discovered repository `aegix.yaml` could set `reporting.output_file` and overwrite an arbitrary file during a machine-format scan. | Auto-discovered configuration is untrusted: `reporting.output_file` and `general.workspace_dir` are ignored with warnings. An explicit `--config` keeps full operator control. Config reads are also limited to small regular files. |
| AEGIX-16 | SARIF and stdin inputs were read without a size ceiling in several CLI and MCP paths. | All CLI SARIF, baseline, manifest, scope, and stdin reads go through a bounded reader (64 MiB ceiling); MCP SARIF and manifest reads use the same ceiling. |
| AEGIX-17 | Several report paths wrote directly without refusing symlinks. | Every report-like write in the CLI now goes through one helper that rejects symlinks and non-regular files and creates only the parent directory. |
| AEGIX-18 | Hardening note: IPv4-compatible IPv6 addresses such as `::169.254.169.254` bypassed the IPv4-mapped metadata and bogon checks. | Address canonicalization now collapses both `::ffff:a.b.c.d` and `::a.b.c.d` to IPv4 before bogon and CIDR checks, while `::` and `::1` retain their IPv6 unspecified and loopback meaning. |
| AEGIX-19 | A 414-byte auto-discovered `aegix.yaml` with a 9-way alias tree expanded through Figment's generic value layer and aborted the CLI with SIGABRT under a 600 MB address-space cap, before any subcommand ran. Typed extraction alone did not protect the path because unknown keys are materialized first. | Configuration parsing now runs the bounded YAML gate first and treats every gate failure as final, so the generic Figment parse never expands a rejected document. Regression tests cover the bomb at the loader and CLI boundaries. |

Rerun evidence against the fixed binary:

- The tab-separated `build.rustc` proof-of-concept no longer creates its marker
  file; the scan reports `metadata_source: pure_rust_fallback` and warns about
  the repository Cargo configuration.
- A 14 KB YAML document expanding to about 4,000,000 nodes is rejected by the
  `api`, `cloud`, `iac`, and `pipeline` commands with a budget error and exit
  code 1, instead of aborting.
- An auto-discovered `aegix.yaml` no longer writes its configured output file;
  passing the same file with `--config` does. A report write through a symlink
  is refused and the link target is unchanged.
- A 65 MiB SARIF file is rejected with the configured size limit rather than
  being read into memory.
- `::169.254.169.254` is now hard-blocked and matches `169.254.0.0/16`, while
  `::1` still matches `::1/128` and is not treated as `0.0.0.1`.
- The 414-byte configuration alias bomb is rejected with a warning and the
  scan continues with exit code 0 under a 600 MB address-space cap. Before the
  fix the same input aborted with exit code 134 before the subcommand ran.

This remains a maintainer static review plus targeted proofs-of-concept, not an
independent penetration test.

### 3.6 Post-release review hardening (v1.1.1)

The fresh review left two residual issues and one latent hardening note. All
were fixed on `main` after the `v1.1.0` tag and are **not** part of the
published `v1.1.0` artifacts.

| ID | Finding | Resolution |
| :--- | :--- | :--- |
| AEGIX-20 | The pure-Rust dependency fallback read root/member `Cargo.toml` and `Cargo.lock` with unbounded `std::fs::read_to_string`. A repository can force this fallback with `.cargo/config`, and a multi-gigabyte lockfile could exhaust memory while `aegix risk` scanned an untrusted tree. | All three reads now use `aegix_core::read_to_string_bounded` with 10 MiB manifest and 16 MiB lockfile ceilings. The reader rejects symlinks and non-regular files before allocating. Regression tests cover oversized root manifests, member manifests, and lockfiles. |
| AEGIX-21 | `aegix fix --auto` wrote generated test files with `fs::write` after `create_dir_all`, following symlinks in an untrusted repository. A repository containing `tests/test_aegix_eradication_<stem>.py -> /outside/victim` overwrote the victim with generated test code; a symlinked `tests` directory redirected the whole write. Source-patch writes used the same follow-on-write primitive. | Every fix output now goes through `aegix_core::write_file_within`. It resolves the deepest existing ancestor, refuses a resolution that leaves the scan target's tree, creates missing directories one component at a time without reusing an entry, unlinks a destination symlink instead of following it, and uses `O_NOFOLLOW` for the final open on Unix. System aliases above the operator-supplied root (for example macOS `/tmp`) remain usable. Skipped test writes are reported instead of silently discarded. Regression tests cover a symlinked destination file, a symlinked `tests` directory outside the root, a symlinked intermediate component, a non-file destination, a root reached through an alias, and crate-root test output above the target. |
| AEGIX-22 | Hardening note: `TrustedKeyRing::from_file` read the operator's `--trusted-keyring` file with an unbounded, symlink-following `read_to_string`; mobile `mask_secret` sliced report strings at fixed byte offsets, which would panic on a non-ASCII match. | The keyring uses the bounded reader with a 1 MiB ceiling and rejects symlinks. Secret masking now slices on character boundaries; the current matching regexes are ASCII-only, so the panic was latent rather than reachable. |

Rerun evidence against the fixed binary:

- The 600 MB sparse `Cargo.lock` now fails immediately with
  `file './Cargo.lock' is 629145600 bytes, exceeding the 16777216 byte limit`
  and exit code 2. Before the fix the same input attempted the read and
  reported an out-of-memory error under a 500 MB cap.
- The same limit applies when `.cargo/config` forces the fallback without
  `--no-cargo-metadata`.
- The original symlink PoC previously grew the victim from 36 to 4,563 bytes.
  After the fix the victim still contains `ORIGINAL VICTIM`, the destination
  is a 4,553-byte regular file, and the run exits 0.
- A repository with `tests -> external` now prints
  `refusing to create output directory through symlink: tests`, leaves the
  external directory empty, and still applies the source patch.


---

## 4. Open risks and accepted limitations

These are known. They are not hidden behind a badge or a marketing claim.

### 4.1 Supply chain

- The published `v1.0.0` artifacts contain `serde_json` 1.0.154, which is
  affected by RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (both dated 2026-12-06).
  `v1.0.1` ships 1.0.157, which fixes both. Do not feed untrusted JSON to a
  `v1.0.0` binary; upgrade to `v1.0.1`.
- `chrono` and `serde_yaml` were replaced in v1.1 by `time` and
  `serde_norway` (backed by the maintained `unsafe-libyaml-norway`). The tree no
  longer contains the unmaintained `chrono`, `serde_yaml`, or `unsafe-libyaml`
  crates, and `cargo audit` reports no advisories.
- The SCA engine ships an embedded advisory catalog. It does not yet sync live
  OSV or GHSA data, so a dependency scan can be stale between releases.
- Third-party GitHub Actions are pinned by commit SHA and updated by Dependabot.
  The pinned action code is immutable, but a compromised upstream release can
  still be pulled in when a pin is deliberately bumped; review those diffs.

### 4.2 Detection quality

- SAST rules are line-scoped regular expressions, not interprocedural taint
  analysis. They can miss flows that cross functions or files, and they can
  flag vulnerable-looking test data. The dogfood baseline documents the latter.
- Secret detection uses pattern matching plus Shannon entropy. It does not
  verify whether a credential is live.
- Container scanning covers Dockerfiles and local OCI tar archives. It does not
  yet traverse every registry-backed layer manifest.
- DAST covers headers, exposure checks, reflection, and redirect handling. It is
  not a full authenticated application fuzzer.

### 4.3 Assurance

- No independent third-party audit has been completed. The December budget is
  $0–$100, so an external audit is a January-or-later item.
- No SOC 2, ISO 27001, or similar certification is claimed.
- Release signing, SBOM generation, SLSA provenance, and a byte-for-byte
  reproducibility check are implemented in the release workflows and ran for
  the `v1.0.0` release; the results are recorded in section 3.1.
- The fuzz smoke job is a short regression check, not continuous fuzzing.

### 4.4 Operational

- Aegix is maintained by one person. Security response targets in `SECURITY.md`
  are best-effort goals, not contractual SLAs.
- The MCP server is stdio-only. A TCP transport is not implemented.
- Windows x86_64 (`x86_64-pc-windows-msvc`) is built, tested, and packaged on
  GitHub-hosted `windows-latest` runners; no other Windows architectures are
  published. Windows binaries are unsigned unless the optional Authenticode
  signing secrets are provisioned. Native Windows subprocess isolation,
  filesystem confinement, self-update, and installer behavior are validated by
  CI tests, not by an independent security audit.

---

## 5. Release recommendation

The P0 and P1 code-level findings are closed, the test and supply-chain gates
pass, and the dogfood scan reports no new findings.

**Recommendation:** `v1.0.0` was tagged on 2026-12-06 and published after all
four platform builds and the publish job succeeded. Its artifacts, checksums,
Cosign signatures, SBOM, provenance, installer, and container image were
verified as recorded in section 3.1.

`v1.0.1` was tagged and published on 2026-12-07 after all four platform builds
and the publish job succeeded. Its artifacts, checksums, Cosign signatures,
SBOM, provenance, installer, and container image were verified as recorded in
section 3.3. Do not move the `v1.0.0` or `v1.0.1` tags.

`v1.1.0` was tagged at `3b3d3dd` and published on 2026-12-10 after the
four-platform build, signing, SBOM, provenance, installer, and container checks
succeeded. AEGIX-20 through AEGIX-22 are fixed on `main` after that tag and are
**not** part of the published `v1.1.0` artifacts. Keep the release-gate rule in
`DECEMBER_PLAN.md`: if a new P0 is discovered, delay the release. Do not
describe this self-audit as an independent audit, and do not claim SOC 2 or ISO
certification.

`v1.1.1` was tagged at `e7cb2da` and published on 2026-12-18 after the
four-platform builds, signing, SBOM, provenance, and container image workflows
succeeded. Its release assets and manifest matched the published SHA-256
checksums. Do not move the `v1.1.1` tag.

The next assurance steps are:

1. Run the fuzz smoke job longer and record the results.
2. Commission an independent penetration test in January 2027.
3. Publish the launch materials and sponsorship program.
4. Confirm the v1.1 `time`/`serde_norway` migration remains advisory-free in CI.
5. Add live OSV/GHSA synchronization with a resilient offline cache.
