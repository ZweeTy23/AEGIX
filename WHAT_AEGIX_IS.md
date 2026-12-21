# What Aegix Is and Is Not

Aegix is a security scanner, not a security guarantee. This page states the
boundary plainly so users and contributors can judge it on what it actually
does.

## What Aegix is

- A **local-first** scanner. Source code and findings stay on the machine unless
  the user explicitly exports them.
- A **pure-Rust CLI** with no Python, JVM, or Node.js runtime.
- A **static analysis and supply-chain tool**: SAST, secret detection, lockfile
  auditing, Dockerfile linting, IaC checks, cloud configuration checks, CI/CD
  checks, mobile manifest checks, and API specification checks.
- A **scope-gated network scanner** for authorized reconnaissance and DAST. It
  requires a signed scope file and fails closed without one.
- An **OASIS SARIF v2.1.0 producer** with deterministic fingerprints, baselines,
  and inline suppressions, so it can feed code scanning and other SARIF tools.
- An **MCP server** that exposes Aegix tools to AI coding assistants with
  workspace-confined paths and read-only defaults.
- **Apache-2.0 open source**. The local CLI is fully functional without a paid
  plan.

## What Aegix is not

- **Not certified.** There is no SOC 2, ISO 27001, or independent penetration
  test yet. The December 2026 report in [SECURITY_AUDIT.md](SECURITY_AUDIT.md)
  is a self-audit.
- **Not a replacement for human review.** A clean scan does not prove an
  application is secure. A finding does not prove it is exploitable.
- **Not an automatic advisory feed.** The SCA engine ships with an embedded
  advisory database, can install signed, versioned advisory bundles with
  `aegix db update` (offline `--bundle` or `--url`), and supports explicit
  opt-in OSV.dev queries with `aegix audit --osv` plus a timestamped local
  cache (`--osv-offline` for cache-only runs). Queries send package names and
  versions to the configured OSV endpoint; there is no live GitHub Security
  Advisories sync or automatic background polling, and only the advisory
  bundle kind has a content schema validator today. It parses Cargo, npm,
  Poetry, uv, Pipfile.lock, and Go module lockfiles plus pinned pip
  requirements.
- **Not a full taint tracker.** The SAST engine uses line-scoped pattern
  matching with bounded automata. It does not claim whole-program data-flow
  analysis.
- **Not a complete OCI image scanner.** Dockerfile linting works; OCI layer
  traversal and package extraction are incomplete.
- **Not a fully autonomous pentester.** Network engines check a bounded set of
  headers, reflections, and configuration issues. They do not replace a
  professional assessment.
- **Not an auto-fix button.** `aegix fix` is dry-run by default. `--auto` writes
  patches that still need review and tests. It refuses shapes it cannot prove.
- **Windows support is x86_64 and covered by CI, with limits.** Aegix ships a
  Windows x86_64 (`x86_64-pc-windows-msvc`) archive containing `aegix.exe`,
  built and tested on GitHub-hosted `windows-latest` runners, with the installer
  smoke-tested in CI. Windows binaries are unsigned unless Authenticode signing
  secrets are configured. On Windows, `aegix update` stages the verified
  replacement and schedules a detached helper to swap it in after the running
  process exits, verify the new binary, and roll back on failure; the result is
  logged beside the executable. Subprocess isolation uses Windows Job Objects
  (spawn suspended, assign, then resume) and filesystem confinement refuses
  symlink/reparse-point traversal. Static cross-compilation is not a substitute
  for the native Windows test run.
- **Not a hosted service in v1.0.x.** There is no dashboard, SSO, RBAC, or team
  control plane in this release.

## Claims Aegix does not make

- “100% detection” or “zero false positives.”
- “Military-grade,” “unhackable,” or “fully autonomous.”
- “Certified,” “audited,” or “compliant” without a named auditor and report.
- “Replaces SAST/DAST/SCA vendors” or “replaces your security team.”
- “Safe to run against any target.” Network scanning requires authorization.

## How to judge it

- Read the [self-audit](SECURITY_AUDIT.md) and its accepted risks.
- Run the paired rule matrix and the dogfood scan described in
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Reproduce the [benchmark](BENCHMARK.md) on your own hardware.
- Check the [limitations](SECURITY_AUDIT.md#4-open-risks-and-accepted-limitations)
  before relying on a clean result.
- Report a vulnerability through [SECURITY.md](SECURITY.md), not a public issue.
