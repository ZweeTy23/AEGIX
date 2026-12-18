# Aegix v1.1.1

**Release date:** 2026-12-18

Aegix is a local-first security scanner written in Rust. This patch release
closes the post-release hardening findings AEGIX-20 through AEGIX-22 from the
December 2026 self-audit.

This is a self-audited release, not a certified product. Read
[What Aegix Is and Is Not](WHAT_AEGIX_IS.md) and the
[self-audit](SECURITY_AUDIT.md) before relying on it.

## Security

- **Bounded Cargo graph reads.** `aegix risk` now reads workspace
  `Cargo.toml` files and `Cargo.lock` through the bounded, symlink-refusing
  reader (10 MiB for manifests, 16 MiB for lockfiles). A repository-forced
  pure-Rust fallback can no longer exhaust memory with a multi-gigabyte
  manifest or lockfile.
- **Symlink-safe fix writes.** `aegix fix` writes generated tests and patched
  sources through a symlink-refusing writer. A repository-supplied `tests`
  symlink or destination link can no longer redirect a write outside the scan
  target; skipped test writes are reported instead of silently dropped.
- **Bounded trusted keyring reads.** SLSA keyrings passed with
  `--trusted-keyring` are read through the bounded, symlink-refusing reader
  with a 1 MiB ceiling.
- **UTF-8-safe secret masking.** Mobile secret masking slices on character
  boundaries, removing a latent panic on non-ASCII matches.

## Install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh | sh
```

Pin this release:

```bash
curl -fsSL https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/main/install.sh \
  | AEGIX_VERSION=1.1.1 sh
```

Container (Linux amd64):

```bash
docker run --rm -v "$PWD:/work" -w /work \
  ghcr.io/yusufjohn-shaik/aegix:v1.1.1 scan .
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

- No independent penetration test, SOC 2, or ISO 27001 certification.
- SAST is line-scoped pattern matching, not whole-program taint analysis.
- The SCA advisory catalog is embedded; live OSV/GHSA sync is still planned.
- OCI layer traversal is incomplete.
- Windows is not a tested release target.
- `aegix fix` is dry-run by default; `--auto` writes patches that still need
  review.
- The container image is published for Linux amd64 only; the release archives
  cover Linux aarch64 and macOS.

## Sponsorship

Aegix is maintained in the open by one person. Sponsorship funds maintenance,
security response, release engineering, fixtures, fuzzing, benchmarks, and
independent review. Sponsors do not receive different scan results or hidden
findings. See [SPONSORSHIP.md](SPONSORSHIP.md).
