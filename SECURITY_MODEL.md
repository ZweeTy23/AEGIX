# 🛡️ Aegix Threat Model & Security Boundaries

This document defines the formal threat model, operational scope, architectural boundaries, and explicit non-goals for the **Aegix** platform.

---

## 1. System Overview & Trust Assumptions

Aegix is an autonomous vulnerability intelligence and remediation tool designed to execute locally in developer workstations and continuous integration (CI/CD) pipelines.

### Trust Boundaries
1. **The Scanner Host:** The environment where Aegix executes (developer laptop, CI runner, container) is assumed to have an authentic, uncompromised operating system.
2. **Target Inputs (Untrusted):**
   - Source code repositories, lockfiles, and configuration files scanned by SAST/SCA/Secret engines are treated as **untrusted input**.
   - Dockerfiles and OCI container image layers are treated as **untrusted archives**.
   - Remote servers probed by Recon/DAST engines are treated as **potentially adversarial hosts**.
3. **Output Telemetry:** OASIS SARIF v2.1.0 and OCSF telemetry produced by Aegix is sanitized of terminal control sequences and ANSI escape codes before emission.

---

## 2. Detection Scope: What Aegix Catches

| Layer | Engine | Primary Detection Capabilities |
| :--- | :--- | :--- |
| **Code (SAST)** | `aegix-sast` | Direct string concatenation in SQL queries (`CG-SQLI-001`), unescaped OS command injection sinks (`CG-CMDI-001`), path traversal sequences (`CG-PATH-001`), weak hashing primitives (MD5/SHA-1 in security contexts, `CG-CRYP-001`), and hardcoded plaintext credentials (`CG-SECR-001`). |
| **Dependencies (SCA)** | `aegix-sca` | Known CVEs and GHSA advisories in parsed `Cargo.lock`, `package-lock.json`, and pinned pip `requirements*.txt`, from an embedded catalog or a verified signed advisory bundle; automated CycloneDX v1.5 and SPDX v2.3 Software Bill of Materials (SBOM) generation. |
| **Credentials** | `aegix-secret` | High-entropy tokens exceeding Shannon entropy thresholds (3.5+ for base64, 3.0+ for hex); multi-provider pattern matching (AWS AKIA/ABIA, GitHub ghp/ghs tokens, Stripe sk_live/rk_live keys, OpenAI sk- keys, Slack xoxb/xoxp tokens, PEM private keys). |
| **Containers (OCI)** | `aegix-container` | Dangerous Dockerfile directives (running as root user, unpinned `latest` base images, `curl \| sh` pipe-to-shell patterns, hardcoded secrets, `ADD` instead of `COPY`); daemonless OCI tar layer package auditing. |
| **Reconnaissance** | `aegix-net` | Authorized TCP port scanning with non-intrusive banner grabbing; cryptographic Proof-of-Authorization (`.security-scope.yaml`) boundary verification. |
| **Dynamic (DAST)** | `aegix-dast` | Protocol-aware security header audits (HSTS, CSP unsafe-inline/unsafe-eval, X-Frame-Options, X-Content-Type-Options nosniff, CORS wildcard + credentials); sensitive endpoint exposure (`/.env`, `/.git/HEAD`, Spring Actuator, Swagger); context-aware parameter reflection (unescaped HTML XSS injection). |

---

## 3. Explicit Non-Goals: What Aegix Does NOT Catch

To maintain transparent engineering integrity, the following areas are outside the scope of current Aegix detection engines:

1. **Complex Business Logic Flaws:**
   Aegix cannot detect domain-specific logic vulnerabilities (e.g., bypassing a multi-step checkout workflow or unauthorized manipulation of account balances) without formal business-logic specifications.
2. **Zero-Day Vulnerabilities in Dependencies:**
   The SCA engine matches dependencies against known vulnerability advisory catalogs (OSV, GitHub Advisories, NVD). Undisclosed zero-day vulnerabilities with no public advisory are not detected by SCA.
3. **Obfuscated or Packed Malware in Binaries:**
   Aegix static and container analysis is focused on software engineering configurations, source code, and package manager manifests. It is not an endpoint antivirus (AV) or behavioral sandboxing engine for packed executable malware.
4. **Multi-Service Distributed Race Conditions:**
   Aegix analyzes local source trees and active endpoints. Distributed race conditions spanning separate asynchronous microservices without shared code analysis are out of scope.

---

## 4. Defensive Rigor: Defending the Scanner Itself

A security scanner running with elevated repository access in CI must not become an attack vector. Aegix enforces defensive controls across all ingestion paths:

### 1. Memory Safety & Zero C-Bindings
- Entire workspace enforces `#![deny(unsafe_code)]` at compile time.
- All TLS communication uses pure Rust `rustls-tls` rather than legacy OpenSSL C-bindings.

### 2. Regular Expression DoS (ReDoS) Immunity
- All pattern matching uses the Rust `regex` crate, which compiles regular expressions into non-backtracking Deterministic Finite Automata (DFA).
- Evaluation runs in linear time $O(n)$ relative to input length, mathematically preventing algorithmic complexity exhaustion attacks.
- SAST, secret, and DAST rule matchers compile with a 1 MB automaton size limit (`size_limit(1024 * 1024)`), so a malformed rule cannot allocate an unbounded DFA.

### 3. DNS Rebinding TOCTOU & SSRF Protection
- **Pre-Flight Host Validation:** Targets and redirect hops are resolved and validated against the Scope Gate before any network connection is opened.
- **Bogon & Cloud Metadata Blacklist:** Link-local addresses and cloud instance metadata services (`169.254.169.254`, IPv6 `[fd00:ec2::254]`) are always rejected. RFC 1918 private subnets are rejected unless an explicitly authorized CIDR covers the address, so a wildcard domain cannot silently pivot into an internal network.
- **Atomic IP Pinning (`PinnedResolver`):** HTTP requests are pinned to the exact IP validated during pre-flight resolution, defeating multi-A DNS rebinding attacks.
- **External Scanner Confinement (`ScopeProxy`):** Nuclei and Schemathesis are pointed at a loopback proxy that re-resolves and scope-validates every request and `CONNECT` tunnel. The external tool never resolves or contacts the target directly, so its own DNS lookup cannot bypass the gate. The proxy binds to `127.0.0.1` on an ephemeral port and is dropped when the supervised process exits; Nuclei additionally runs with redirects disabled and only HTTP templates, and Schemathesis runs with `--max-redirects 0`. Residual risk: an authorized hostname may resolve to any public address by design, TLS payloads inside `CONNECT` are not inspected, and another local process that discovers the ephemeral port while a scan runs could use the proxy. Loopback access already implies host compromise, so this does not widen the trust boundary.

### 4. Decompression Bomb & Resource Exhaustion Defense
- **Streaming Response Reader:** HTTP response bodies are read chunk-by-chunk with a strict 2 MB ceiling (`MAX_BODY_BYTES`). If chunked compression bombs attempt to expand beyond 2 MB, the connection is aborted immediately.
- **Subprocess Buffer Bounds:** All supervised external tools executed via `aegix-proc` (e.g., Nmap, Nuclei) enforce hard 10 MB maximum stdout/stderr buffer limits and mandatory execution timeouts.
- **Credential Handling:** API headers are redacted from logs before they are printed. They are still passed to Schemathesis on its command line, so a local user who can read process arguments on the scanner host can see them for the duration of an authenticated run. Run authenticated API scans on a dedicated runner or ephemeral host, and prefer short-lived tokens.
- **Archive Extraction Bounds:** Tarball readers validate paths against Zip-Slip path traversal attacks and reject entries referencing `..` or leading slashes.

### 5. Signed Content Bundles
Advisory and rule data can be updated without rebuilding the binary through signed content bundles (`aegix-bundle`, `aegix db`):

- **Signature and Envelope:** Bundles are DSSE v1 envelopes (`payloadType: application/vnd.aegix.content-bundle+json`) signed with Ed25519 over the pre-authentication encoding. Verification uses `ring` directly, caps keyring input at 256 KiB, envelope at 24 MiB, decoded payload at 16 MiB, content at 12 MiB, and signatures at 8; signature bytes must be exactly 64 bytes. Signature verification happens before the signed payload document is parsed. The document uses `deny_unknown_fields` and carries `schema_version`, kind, monotonic version, `created_at`, `expires_at`, `min_aegix_version`, `content_sha256`, and base64 content.
- **Pinned Trust Root:** The release binary compiles the pinned public root key `aegix-bundle-root-2026a`. Its private key is offline and is not in the repository or binary. This trust store is independent of the pipeline/SLSA `--trusted-keyring` verification path. An explicit `--keyring FILE` or `AEGIX_BUNDLE_KEYRING` replaces the compiled roots for private mirrors and tests; key entries support validity windows and explicit revocation. Root rotation is an overlap: ship a binary trusting the old and new keys, switch bundle signing to the new key, then ship a binary that removes or revokes the old key.
- **Time, Version, and Hash Checks:** Bundles must have `expires_at > created_at`, `created_at` within 5 minutes of the verifier clock, `expires_at` in the future, and `min_aegix_version` no greater than the running Aegix SemVer. The decoded content hash must match `content_sha256`. `aegix db update` and `aegix db verify` fail closed on any mismatch.
- **Strict Data-Only Content:** `aegix-sca` accepts only declarative advisory records (`schema_version: 1`, maximum 50,000 advisories), rejects unknown fields, parses affected SemVer ranges and fixed versions, validates CVE IDs, package names, and severity allowlists, enforces bounded string lengths and finite CVSS `0..=10` / EPSS `0..=1` values, and rejects control characters. Correctly signed bundles with invalid content are rejected before installation, covering the `signed != correct` case; the test suite keeps positive and negative fixtures for envelope verification, schema validation, and scan matching. Only the `advisories` kind has a content validator in this build; other kinds fail closed. The embedded catalog remains the default fallback when no valid bundle is installed.
- **Anti-Rollback and Last-Known-Good Store:** Bundles live under `~/.aegix/db` (or `AEGIX_DB_DIR`). Each kind has a strictly increasing version; downgrades and same-version replay are rejected. Installation verifies the envelope, schema, expiry, content hash, and version before atomically writing the bundle file and `state.json` via temporary files, `fsync`, and rename. The previous signed bundle is retained as a last-known-good copy. The active envelope's stored hash and metadata are re-verified on read. Symlinked store paths/state/input files are refused, and `--bundle` reads are bounded. `aegix audit` may use an expired last-known-good bundle with a warning so scans do not silently lose advisory coverage, but expired bundles are never installed or accepted by `db verify`. Local store integrity assumes the store directory is writable only by the user; an attacker who can rewrite the store can substitute state, as with any user-local cache.
- **Input Paths and Limitations:** `aegix db update --bundle FILE` is the offline/air-gapped import path; `--url` requires HTTPS, rejects embedded credentials and redirects, and streams the response through the same 24 MiB ceiling. There is no published bundle distribution pipeline and no live GitHub Security Advisories feed yet, and cryptographic validity does not guarantee advisory correctness. Bundle publication should pair schema/matching fixtures with staged/canary rollout; reproducible/SLSA-attested bundle artifacts and SBOM generation remain follow-up work.

### 6. Opt-in OSV.dev Synchronization
`aegix audit --osv` can query OSV.dev for the scanned package coordinates and merge matching advisories with the local embedded/installed catalog:

- **Explicit Network Consent:** OSV sync is off by default. `--osv` sends each package's ecosystem, name, and version to `https://api.osv.dev/v1/query` (or `--osv-url` / `AEGIX_OSV_URL`). `--osv-offline` makes no network requests and uses the local cache only.
- **Transport and Response Bounds:** The OSV client requires HTTPS except for loopback hosts (for local mirrors/tests), rejects embedded credentials, query strings, fragments, and redirects, uses bounded connect/total timeouts, and caps each response at 4 MiB, 512 advisories per package, and bounded text/id fields. Malformed records are dropped with conservative severity fallback (`MEDIUM` / 5.5) rather than silently omitting an unclassified advisory.
- **Local Cache:** Cache entries are stored per exact package coordinate with an RFC 3339 `queried_at` timestamp, a 24-hour freshness window, and a 16 MiB / 20,000-entry ceiling. Cache files are strictly validated, including cross-checking advisory coordinates against their keys, and written atomically with mode `0600`, symlink refusal, and fsync. Fresh entries avoid network I/O; stale entries remain usable as last-known data with an explicit warning when offline or when the first live request fails. Corrupt cache files fail closed. Live OSV API responses provide no EPSS score, so live findings keep EPSS at `0.0` rather than inventing one.

---

## 7. Vulnerability Reporting

If you discover a security vulnerability within Aegix itself, please report it responsibly according to our [Security Policy](SECURITY.md) via private GitHub Security Advisories. Do not open public issues for zero-day vulnerabilities in this platform.
