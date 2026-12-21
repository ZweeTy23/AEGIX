# Changelog

All notable changes to Aegix are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-20

### Added

- Native Windows x86_64 (`x86_64-pc-windows-msvc`) support:
  - Subprocess supervision on Windows uses a Job Object with
    `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` through `process-wrap`. Children are
    spawned suspended, assigned to the job, then resumed, so a descendant
    cannot escape before assignment; timeout, cancellation, or drop terminates
    the whole process tree.
  - Bounded file reads and remediation writes on Windows open with
    `FILE_FLAG_OPEN_REPARSE_POINT` instead of following symlinks/reparse
    points, keeping confinement atomic against link swaps.
  - The self-updater copies the verified staged binary next to the active
    executable before swapping, avoiding cross-volume renames, and handles
    Windows rename replacement and rollback fallbacks. On Windows, where a
    running executable image is locked, `aegix update` stages the verified
    candidate and schedules a detached PowerShell helper that applies the
    swap after the process exits, smoke-tests the new `aegix.exe`, rolls back
    on failure, and records the outcome in `.aegix-update.<pid>.log` beside
    the executable.
  - Added `install.ps1` with local-archive mode for offline/test installs, a
    `windows-latest` quality-gate CI job that also packages and smoke-tests
    the installer, a `x86_64-pc-windows-msvc` release archive (`aegix.exe`),
    Windows-safe archive validation tests that no longer shell out to `tar`,
    and an optional Authenticode signing step when PFX secrets are provided.
    Windows binaries remain unsigned unless a trusted code-signing
    certificate is provisioned.
- `aegix scan --staged` scans only blobs staged in the git index for
  pre-commit use. Staged content is read from the git object database by
  object id, so unstaged working-tree edits cannot hide what is being
  committed and working-tree symlinks are never followed. Deletions and
  symlink/submodule entries are skipped; `--exclude` and `--min-severity`
  behave as in a full scan. `--staged` covers the SAST and secret engines
  and rejects `--container-only`.

## [1.1.1] - 2026-12-18

### Security

- `aegix risk` now reads workspace `Cargo.toml` files and `Cargo.lock`
  through the bounded, symlink-refusing reader (10 MiB for manifests, 16 MiB
  for lockfiles). A repository-forced pure-Rust fallback can no longer exhaust
  memory with a multi-gigabyte manifest or lockfile.
- `aegix fix` writes generated tests and patched sources through a
  symlink-refusing writer. A repository-supplied `tests` symlink or
  destination link can no longer redirect a write outside the scan target;
  skipped test writes are reported instead of silently dropped.
- Trusted SLSA keyrings passed with `--trusted-keyring` are read through the
  bounded, symlink-refusing reader with a 1 MiB ceiling.
- Mobile secret masking slices on character boundaries, removing a latent
  panic on non-ASCII matches.
- Content bundle verification authenticates the DSSE/Ed25519 envelope before
  parsing the signed document, verifies the content SHA-256 hash, rejects
  expired or future-dated bundles, enforces the minimum Aegix version, and
  caps envelope, payload, content, signature, and JSON schema sizes.
- `aegix db update` rejects tampered, untrusted, expired, rollback/replay, and
  correctly signed but schema-invalid bundles before changing the store. The
  store refuses symlinked inputs/store paths, writes atomically, and retains
  the previous bundle as a last-known-good copy.

### Added

- Signed, versioned content bundle foundation (`aegix-bundle`) for shipping
  advisory and rule data without a binary release. Bundles use a DSSE v1
  Ed25519 envelope with `application/vnd.aegix.content-bundle+json`, a pinned
  compiled root key (`aegix-bundle-root-2026a`), strict schema/versioning,
  creation and expiry timestamps, a minimum Aegix SemVer requirement, content
  SHA-256 verification, and per-kind monotonic versions with anti-rollback
  enforcement. Key rotation, validity windows, and explicit revocation are
  supported through the trust store; it is independent of the pipeline/SLSA
  `--trusted-keyring` trust root. An explicit `--keyring FILE` or
  `AEGIX_BUNDLE_KEYRING` replaces the compiled roots for private mirrors and
  tests.
- CLI commands `aegix db update [--bundle FILE] [--url HTTPS_URL]`,
  `aegix db status`, and `aegix db verify --bundle FILE`. Local `--bundle`
  import supports offline/air-gapped workflows; `--url` requires HTTPS,
  rejects embedded credentials and redirects, and enforces the same byte
  limit. `AEGIX_DB_DIR`, `AEGIX_BUNDLE_KEYRING`, and `AEGIX_BUNDLE_URL` provide
  non-flag overrides.
- Strict `aegix-sca` advisory bundle schema validation (`schema_version: 1`,
  deny unknown fields, bounded advisory/string counts, SemVer range and fixed
  version parsing, CVE/package/severity validation, CVSS and EPSS bounds) with
  validated records converted into the SCA `VulnerabilityDatabase`. Only the
  `advisories` kind has a content validator in this build; other kinds fail
  closed.
- `aegix audit` now consumes the verified installed advisory bundle when one
  is present, and falls back to the embedded 9-advisory catalog when none is
  installed. An expired signed bundle is still usable as last-known-good data
  during scans with a warning to run `aegix db update`; expired bundles are
  rejected by `db update` and `db verify`.

- Added opt-in live OSV.dev synchronization to `aegix audit`:
  `--osv` queries `https://api.osv.dev/v1/query` per scanned package
  coordinate and merges findings with the local catalog; `--osv-offline` uses
  cached data only; `--osv-cache`, `--osv-url`, `AEGIX_OSV_CACHE`, and
  `AEGIX_OSV_URL` override paths and endpoints. Cache entries are keyed by exact
  coordinate with RFC 3339 timestamps, a 24-hour freshness window, bounded
  size/entries, strict validation, atomic `0600` writes, and stale
  last-known-good fallback with explicit warnings. The client requires HTTPS
  outside loopback hosts, rejects credentials/redirects/query strings, and caps
  responses and advisory text. Live findings retain a neutral `MEDIUM` / 5.5
  assessment when OSV provides no recognized severity, and keep EPSS at `0.0`
  because the OSV API does not supply it.
- Added SCA lockfile parsers for Poetry `poetry.lock` (with sibling
  `pyproject.toml` direct-dependency resolution), `uv.lock` (workspace-aware
  direct dependencies and checksums), Pipenv `Pipfile.lock` (sibling `Pipfile`
  direct classification), and Go `go.mod`/`go.sum` (direct vs `// indirect`,
  sibling checksum attachment, `go.sum` standalone fallback, and same-directory
  `go.sum` deduplication). Added a `Go` ecosystem (PURL type `golang`, OSV
  ecosystem `Go`), PEP 503 PyPI name normalization, exact-coordinate matching
  for non-SemVer versions such as Go pseudo-versions, and one-based lockfile
  line hints propagated through findings, SARIF, terminal output, and
  `aegix risk` (including per-finding lockfile attribution).
- Cargo and npm parsers now derive direct dependencies from workspace/root
  dependency edges instead of approximating them from top-level layout, and all
  parsers attach package line hints where the lockfile format allows.

## [1.1.0] - 2026-12-10

### Security

- Updated the yanked `serde`, `serde_core`, and `serde_derive` 1.0.229
  releases to 1.0.230.
- `cargo metadata` is skipped whenever a scanned repository supplies a Cargo
  configuration file anywhere between the manifest root and the repository
  boundary. A repo-supplied `build.rustc` can execute arbitrary code; the old
  substring check also missed tab-separated keys. The child now pins
  `RUSTUP_TOOLCHAIN` and disables `RUSTUP_AUTO_INSTALL`.
- Untrusted YAML is parsed under a shared 2,000,000-node expansion budget with
  a bounded multi-document stream. Alias bombs that previously aborted the API,
  cloud, IaC, or pipeline engine now fail with a budget error.
- Configuration loading applies the bounded YAML gate before Figment's generic
  value layer. A 414-byte auto-discovered `aegix.yaml` alias bomb that
  previously aborted the CLI with SIGABRT is ignored with a warning and the
  scan continues with defaults.
- An auto-discovered repository `aegix.yaml` can no longer choose
  `reporting.output_file` or `general.workspace_dir`; those keys are ignored
  with a warning unless the file is passed explicitly through `--config`.
- SARIF, baseline, manifest, scope, and stdin reads in the CLI, plus SARIF and
  manifest reads in the MCP server, are capped at 64 MiB. Report writes refuse
  symlinks and non-regular files.
- IPv4-compatible IPv6 addresses (`::a.b.c.d`) are canonicalized before bogon
  and CIDR checks, so `::169.254.169.254` is treated as the link-local metadata
  address while `::` and `::1` keep their IPv6 meaning.

### Fixed

- Scope wildcard entries now match only subdomains at a DNS label boundary and
  no longer authorize the apex or lookalike domains; empty and inner wildcards
  are rejected at load, verification, and use time.
- The external Schemathesis runner now returns before spawning on `--dry-run`,
  refuses non-GET/HEAD/OPTIONS operations without `--allow-destructive`, and
  propagates `--max-rps`; it also uses Schemathesis 4.x flag names.
- Nuclei and Schemathesis traffic is routed through a loopback scope proxy that
  re-resolves and validates every connection, closing the DNS-rebinding gap.
- HCL block depth and XML plist nesting are capped, malformed or inverted scope
  validity windows fail closed, and generated MCP test paths reject symlinked
  components.
- Cross-origin redirects are no longer followed by the DAST client, credential
  headers are redacted from Schemathesis logs, and SARIF confidence is emitted
  only in the schema-valid `properties` bag.
- The workflow generated by `aegix init` pins third-party actions and fetches
  `install.sh` from the immutable release tag instead of `main`.

### Added

- Fuzz targets for the Terraform HCL parser, XML/binary plist and
  entitlements depth guard, and the OpenAPI/Swagger spec parser, added to the
  CI fuzz-smoke matrix.
- A YAML fuzz target covering the API, cloud, IaC, and pipeline engines, with
  an alias-bomb corpus seed.
- SCA now parses pinned pip `requirements*.txt` files (`name==version`),
  including extras, environment markers, `--hash` options, comments, line
  continuations, and `requirements/*.txt` layouts, and matches them against the
  embedded PyPI advisory catalog.

- `aegix scan` and `aegix audit` accept `--output FILE` for machine-readable
  formats, with `reporting.output_file` as the configured default.

### Changed

- Replaced the deprecated `serde_yaml`/`unsafe-libyaml` stack with
  `serde_norway` and the maintained `unsafe-libyaml-norway`, and replaced
  `chrono` with `time` for timestamps and RFC 3339 parsing. `deny.toml` no
  longer carries an advisory ignore list.
- `process.timeout_seconds` and `process.max_output_bytes` now apply to
  supervised nuclei, nmap, and Schemathesis runs instead of being ignored. The
  default timeout is 120 seconds so existing nmap and Schemathesis scans are
  not shortened.
- `reporting.sarif_enabled: false` now fails `--format sarif` with a clear
  configuration error, and `reporting.output_file` is honored for machine
  output.

## [1.0.1] - 2026-12-07

### Security

- Bumped `serde_json` from 1.0.154 to 1.0.157, fixing RUSTSEC-2026-0649
  (RawValue validation bypass) and RUSTSEC-2026-0650 (stack overflow when
  parsing untrusted `Value` input).

### Fixed

- SCA SARIF findings now reference the lockfile that contains the vulnerable
  package instead of always the first lockfile in the scan.
- Executive terminal dashboard rows now keep a uniform 80-column width when
  ANSI colors are enabled.
- An explicitly requested `--config` file that is missing or malformed now
  fails the command instead of silently running with defaults.
- `general.log_level` and `general.workspace_dir` are now honored; the MCP
  server uses the configured workspace when `--workspace` is omitted.

### Changed

- Removed the unimplemented `aegix mcp --port` option; `aegix mcp` runs the MCP
  JSON-RPC server over stdio.
- Removed the scan banner's `Workspace:` line because it displayed an unrelated
  configuration field rather than the scan target.

## [1.0.0] - 2026-12-06

### Added

- Paired known-bad / known-good fixtures for every built-in SAST, secret,
  Dockerfile, and DAST header rule.
- `cargo-fuzz` smoke targets for Cargo.lock, npm lockfiles, Dockerfiles, and OCI
  tar streams.
- `cargo-audit` and `cargo-deny` CI gates with a documented license and source
  policy.
- Dogfood self-scan with SARIF upload and a reviewed baseline for intentional
  test fixtures.
- A December 2026 self-audit with closed findings and accepted risks.
- Repeatable `--exclude` paths for `aegix scan`, applied to SAST and secret
  discovery.
- Tag-driven release workflow with Linux and macOS archives containing the
  binary, license, README, and changelog; a release manifest; SHA-256 checksums;
  keyless Cosign signatures; a CycloneDX SBOM; and SLSA build provenance.
- Distroless, non-root container image definition for GHCR.
- Checksum-verifying `install.sh` for Linux and macOS.
- `aegix init` bootstraps a repository with a config, empty baseline, GitHub
  Actions workflow, and a `.gitignore` entry for generated SARIF. It refuses to
  overwrite existing files without `--force` and refuses to write through
  symlinks.
- A reproducible local benchmark (`scripts/benchmark.sh`) with wall-time,
  peak-RSS, and fixture detection checks, plus the results in `BENCHMARK.md`.
- Reproducible build instructions and a CI check that compares two clean Linux
  musl builds byte for byte.
- All GitHub Actions are pinned to commit SHAs, with weekly Dependabot updates.
- A `WHAT_AEGIX_IS.md` page that states the supported scope and the claims the
  project does not make.
- `security.txt`, funding metadata, and this changelog.

### Changed

- SAST rules now match line by line, so unrelated tokens on separate lines
  cannot combine into a false positive.
- SQL injection and command injection patterns require a real sink and catch
  f-string and template-string interpolation.
- README, threat model, and security policy now match the implementation:
  SHA-256 / `logicalLocationTokenHash/v2` fingerprints, bounded rule automata,
  current scan output, and best-effort response targets.
- Release manifests record the actual version and `GIT_COMMIT` instead of a
  hardcoded value.
- Container base images are pinned by digest, and the runtime image carries OCI
  metadata labels.

### Fixed

- `aegix dist manifest --help` and `aegix dist package --help` no longer panic
  on duplicate `-v` short options.
- The release profile now uses thin LTO, one codegen unit, symbol stripping, and
  abort-on-panic for smaller binaries.
- `aegix audit .` now discovers lockfiles when the scan root is `.` or a hidden
  directory instead of silently reporting zero dependencies.

## [0.9.0] - 2026-12-04

### Added

- Local-first SAST, secret, SCA, container, IaC, cloud, pipeline, mobile, API,
  threat-modeling, attack-graph, risk, remediation, reporting, and distribution
  engines.
- OASIS SARIF v2.1.0 and OCSF v1.3.0 output, baselines, and inline
  suppressions.
- MCP stdio server with workspace-confined paths and read-only defaults.
- Mandatory HMAC scope gates for network and dynamic scanning.
- Apache-2.0 license, DCO enforcement, code of conduct, and security policy.

[1.2.0]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.2.0
[1.1.1]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.1.1
[1.1.0]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.1.0
[1.0.1]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.0.1
[1.0.0]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v1.0.0
[0.9.0]: https://github.com/yusufjohn-shaik/AEGIX/releases/tag/v0.9.0
