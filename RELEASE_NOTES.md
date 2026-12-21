# Aegix v1.2.0

**Release date:** 2026-12-20

Aegix is a local-first security scanner written in Rust. This release adds
native Windows x86_64 support alongside the Linux and macOS builds, and
includes pre-commit staged scanning.

This is a self-audited release, not a certified product. Read
[What Aegix Is and Is Not](WHAT_AEGIX_IS.md) and the
[self-audit](SECURITY_AUDIT.md) before relying on it.

## Added

- **Native Windows x86_64 support.** The release archive
  `aegix-x86_64-pc-windows-msvc.tar.gz` contains `aegix.exe`.
  - Subprocesses run in a Windows Job Object with kill-on-job-close, closing
    the spawn-to-assignment race and terminating descendants on timeout,
    cancellation, or drop.
  - File reads and remediation writes open reparse points without following
    them and reject non-regular files after open.
  - `aegix update` stages the verified replacement next to the active binary
    and schedules a detached helper that swaps it in after the process exits,
    smoke-tests the new binary, rolls back on failure, and writes the result to
    `.aegix-update.<pid>.log` beside the executable.
  - `install.ps1` installs `aegix.exe` after SHA-256 verification and optional
    Cosign verification, with local-archive mode for offline installs.
- **Staged pre-commit scanning.** `aegix scan --staged` scans only blobs staged
  in the git index for the SAST and secret engines, skipping deletions and
  symlink/submodule entries.

## Install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.ps1 | iex
```

Pin this release:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh \
  | AEGIX_VERSION=1.2.0 sh
```

```powershell
$env:AEGIX_VERSION = '1.2.0'
irm https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.ps1 | iex
```

Container (Linux amd64):

```bash
docker run --rm -v "$PWD:/work" -w /work \
  ghcr.io/yusufjohn-shaik/aegix:v1.2.0 scan .
```

The image runs as UID 65532, so the workspace must be readable by that user.
On SELinux hosts, add `:z` to the mount (`-v "$PWD:/work:ro,z"`).

From source:

```bash
cargo install --git https://github.com/yusufjohn-shaik/AEGIX.git --locked aegix-cli
```

## Verify the release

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

The release also includes `aegix-sbom.cdx.json` and
`release-manifest.json`.

## Known limits

- Windows binaries are unsigned unless a trusted Authenticode certificate is
  provisioned; no certificate is assumed by this release.
- No independent penetration test, SOC 2, or ISO 27001 certification.
- SAST is line-scoped pattern matching, not whole-program taint analysis.
- The SCA advisory catalog is embedded; live OSV/GHSA sync requires the
  opt-in cache workflow.
- OCI layer traversal is incomplete.
- `aegix fix` is dry-run by default; `--auto` writes patches that still need
  review.
- The container image is published for Linux amd64 only; the release archives
  cover Linux x86_64/aarch64, macOS x86_64/aarch64, and Windows x86_64.

## Sponsorship

Aegix is maintained in the open by one person. Sponsorship funds maintenance,
security response, release engineering, fixtures, fuzzing, benchmarks, and
independent review. Sponsors do not receive different scan results or hidden
findings. See [SPONSORSHIP.md](SPONSORSHIP.md).
