#![deny(unsafe_code)]

use aegix_api::{ApiConfig, ApiEngine, ApiScanner};
use aegix_cloud::{CloudEngine, CloudScanner};
use aegix_container::{ContainerAuditReport, ContainerEngine, ContainerScanner};
use aegix_core::config::AegixConfig;
use aegix_core::read_to_string_bounded;
use aegix_core::sarif::{Message, ReportingDescriptor, SarifLevel, SarifLog, SarifResult};
use aegix_core::text::sanitize_terminal;
use aegix_core::AegixBaseline;
use aegix_dast::{DastEngine, DastScanner, DastTarget, FindingSeverity};
use aegix_fix::{FixEngine, FixScanOptions, RemediationEngine, SourceLanguage};
use aegix_iac::{IacEngine, IacScanner};
use aegix_net::{
    generate_scope_hmac, verify_scope_hmac, NetworkEngine, NetworkScanner, ScopeGate,
    SecurityScope, DEFAULT_TOP_PORTS,
};
use aegix_pipeline::{PipelineEngine, PipelineScanner};
use aegix_sast::{NativeRuleEngine, SastAnalyzer, ScanContext};
use aegix_sca::osv::{OsvCache, OsvClient};
use aegix_sca::sbom::{generate_cyclonedx_json, generate_spdx_json};
use aegix_sca::{parse_advisory_bundle, ScaAnalyzer, ScaEngine, VulnerabilityDatabase};
use aegix_secret::{SecretEngine, SecretScanner};
use aegix_ui::{
    DashboardRenderer, DefaultHtmlReportGenerator, DefaultMetricsAggregator,
    DefaultTerminalDashboard, ReportAggregator, ReportGenerator,
};
use anyhow::Context as _;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
use tracing::Level;
use tracing_subscriber::FmtSubscriber;
use url::Url;

mod staged;

#[derive(Parser, Debug)]
#[command(
    name = "aegix",
    version = env!("CARGO_PKG_VERSION"),
    about = "Autonomous Vulnerability Intelligence & Remediation Platform",
    long_about = "Aegix is a high-performance open-source vulnerability intelligence platform\nbuilt in pure Rust. It discovers flaws across modern stacks, correlates attack path graphs (DAG),\nand synthesizes reviewable AST-verified code fixes."
)]
pub struct Cli {
    /// Custom configuration file path (defaults to aegix.yaml)
    #[arg(global = true, short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Enable verbose diagnostic logging
    #[arg(global = true, short, long)]
    pub verbose: bool,

    /// Suppress all non-essential output
    #[arg(global = true, short, long)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum Commands {
    /// Initialize Aegix in a repository with a config, baseline, and CI workflow
    Init(InitArgs),

    /// Perform deep vulnerability discovery across the codebase
    Scan(ScanArgs),

    /// Audit dependency lockfiles for supply-chain vulnerabilities
    Audit(AuditArgs),

    /// Verify, install, and inspect signed content bundles (advisories/rules)
    Db(DbArgs),

    /// Sign or verify a .security-scope.yaml Proof-of-Authorization file
    Scope(ScopeArgs),

    /// Perform network reconnaissance against an authorized target with Scope Gate enforcement
    Recon(ReconArgs),

    /// Perform dynamic application security testing (DAST) with Scope Gate enforcement
    Dast(DastArgs),

    /// Audit and fuzz API contracts (OpenAPI 3.0/3.1, Swagger 2.0)
    Api(ApiArgs),

    /// Audit multi-cloud infrastructure and IAM entitlements (CSPM & CIEM)
    Cloud(CloudArgs),

    /// Audit Infrastructure as Code (Kubernetes YAML/JSON, Helm, Terraform)
    Iac(IacArgs),

    /// Audit CI/CD pipelines (GitHub Actions, GitLab CI) and SLSA provenance attestations
    Pipeline(PipelineArgs),

    /// Audit mobile applications (Android APK, AndroidManifest.xml, iOS IPA, Info.plist, Entitlements)
    Mobile(MobileArgs),

    /// Threat modeling, STRIDE classification, and MITRE ATT&CK Matrix generation
    Threat(ThreatArgs),

    /// Trace multi-layer attack paths and correlate findings via in-memory DAG
    Trace(TraceArgs),

    /// Prioritize vulnerabilities via Tri-Factor score (CVSS x EPSS x Reachability) and Rust reachability
    Risk(RiskArgs),

    /// Synthesize reviewable syntax-preserving AST code fixes (dry-run by default)
    Fix(FixArgs),

    /// Generate executive security reports and interactive terminal dashboards
    Report(ReportArgs),

    /// Launch Aegix as an AI agent Model Context Protocol (MCP) server
    Mcp(McpArgs),

    /// Multi-architecture release packaging, manifest generation, and artifact verification
    Dist(DistArgs),

    /// Check for updates and perform atomic self-update with automatic rollback
    Update(UpdateArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct InitArgs {
    /// Repository directory to initialize (defaults to current directory)
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Overwrite generated files that already exist
    #[arg(long)]
    pub force: bool,

    /// Skip creating the GitHub Actions workflow
    #[arg(long)]
    pub no_ci: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ScanArgs {
    /// Target directory or source file to scan
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Output report format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Write machine-readable output to FILE instead of stdout (JSON or SARIF)
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Save discovered findings as a new baseline snapshot file
    #[arg(long, value_name = "FILE")]
    pub save_baseline: Option<PathBuf>,

    /// Filter findings against a baseline snapshot file, suppressing known alerts
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Minimum severity threshold
    #[arg(long, value_name = "LEVEL")]
    pub min_severity: Option<String>,

    /// Only scan for secrets and leaked credentials
    #[arg(long)]
    pub secrets_only: bool,

    /// Disable secret and credential scanning during code scan
    #[arg(long)]
    pub no_secrets: bool,

    /// Only scan container Dockerfiles and image layers
    #[arg(long)]
    pub container_only: bool,

    /// Disable container and Dockerfile scanning during code scan
    #[arg(long)]
    pub no_container: bool,

    /// Exclude a file or directory path component from the scan (repeatable)
    #[arg(long, value_name = "PATTERN", action = clap::ArgAction::Append)]
    pub exclude: Vec<String>,

    /// Only scan files staged in the git index (for pre-commit hooks)
    #[arg(long)]
    pub staged: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct AuditArgs {
    /// Target directory or dependency manifest (defaults to current directory)
    #[arg(default_value = ".")]
    pub target: String,

    /// Output report format
    #[arg(short, long, value_enum, default_value_t = AuditFormat::Terminal)]
    pub format: AuditFormat,

    /// Write machine-readable output to FILE instead of stdout (JSON, SARIF, CycloneDX, or SPDX)
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Query the public OSV.dev API for scanned packages and merge findings
    /// (opt-in; sends package names and versions to the configured OSV endpoint)
    #[arg(long, default_value_t = false)]
    pub osv: bool,

    /// With --osv, use only the local OSV cache and make no network requests
    #[arg(long, default_value_t = false, requires = "osv")]
    pub osv_offline: bool,

    /// Override OSV cache JSON file (default: $AEGIX_OSV_CACHE, $XDG_CACHE_HOME/aegix/osv-cache.json, or ~/.aegix/osv-cache.json)
    #[arg(long, value_name = "FILE", env = "AEGIX_OSV_CACHE")]
    pub osv_cache: Option<PathBuf>,

    /// Override OSV API base URL (https:// required except for loopback test mirrors)
    #[arg(
        long,
        value_name = "URL",
        env = "AEGIX_OSV_URL",
        default_value = "https://api.osv.dev"
    )]
    pub osv_url: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct DbArgs {
    /// Override content bundle cache directory (default: ~/.aegix/db)
    #[arg(long, global = true, value_name = "DIR")]
    pub store: Option<PathBuf>,

    /// Override trusted bundle keyring JSON (default: compiled pinned root key)
    #[arg(long, global = true, value_name = "FILE")]
    pub keyring: Option<PathBuf>,

    #[command(subcommand)]
    pub action: DbSubcommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum DbSubcommand {
    /// Verify and atomically install a signed content bundle
    Update(DbUpdateArgs),

    /// Show installed content bundle versions, hashes, and expiry
    Status,

    /// Verify a signed content bundle against the trust root without installing
    Verify(DbVerifyArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct DbUpdateArgs {
    /// Local signed bundle file to verify and install (offline/air-gapped import)
    #[arg(long, value_name = "FILE", conflicts_with = "url")]
    pub bundle: Option<PathBuf>,

    /// HTTPS URL of a signed bundle to verify and install
    #[arg(
        long,
        value_name = "URL",
        env = "AEGIX_BUNDLE_URL",
        conflicts_with = "bundle"
    )]
    pub url: Option<String>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct DbVerifyArgs {
    /// Local signed bundle file to verify without installing
    #[arg(long, value_name = "FILE")]
    pub bundle: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ScopeArgs {
    #[command(subcommand)]
    pub command: ScopeCommands,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum ScopeCommands {
    /// Sign a scope file with an HMAC-SHA256 engagement key
    Sign(ScopeSignArgs),

    /// Verify a scope file signature
    Verify(ScopeVerifyArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ScopeSignArgs {
    /// Path to the .security-scope.yaml file
    #[arg(long, default_value = ".security-scope.yaml")]
    pub scope: PathBuf,

    /// HMAC-SHA256 engagement key
    #[arg(long, env = "AEGIX_SCOPE_KEY", value_name = "KEY")]
    pub key: String,

    /// Write the signature back into the scope file
    #[arg(long)]
    pub write: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ScopeVerifyArgs {
    /// Path to the .security-scope.yaml file
    #[arg(long, default_value = ".security-scope.yaml")]
    pub scope: PathBuf,

    /// HMAC-SHA256 engagement key
    #[arg(long, env = "AEGIX_SCOPE_KEY", value_name = "KEY")]
    pub key: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ReconArgs {
    /// Target hostname or IP address to scan
    pub target: String,

    /// Path to the .security-scope.yaml file
    #[arg(long, default_value = ".security-scope.yaml")]
    pub scope: PathBuf,

    /// HMAC-SHA256 secret key to verify scope authenticity (required unless --allow-localhost-unverified)
    #[arg(long, env = "AEGIX_SCOPE_KEY")]
    pub scope_key: Option<String>,

    /// Allow an unverified, loopback-only scan for local development
    #[arg(long)]
    pub allow_localhost_unverified: bool,

    /// Target ports to scan ('top100', '80,443', '1-1024')
    #[arg(long, default_value = "top100")]
    pub ports: String,

    /// Per-probe connection timeout in milliseconds
    #[arg(long, default_value_t = 1000)]
    pub timeout: u64,

    /// Maximum concurrent TCP probes
    #[arg(long, default_value_t = 128)]
    pub concurrency: usize,

    /// Supervise host-installed Nmap for scanning
    #[arg(long)]
    pub nmap: bool,

    /// Output report format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct DastArgs {
    /// Target base URL to scan (e.g. http://127.0.0.1:8080)
    pub target: String,

    /// Path to .security-scope.yaml file
    #[arg(long)]
    pub scope: Option<PathBuf>,

    /// Cryptographic HMAC-SHA256 scope validation key
    #[arg(long, env = "AEGIX_SCOPE_KEY")]
    pub scope_key: Option<String>,

    /// Allow an unverified, loopback-only DAST scan for local development
    #[arg(long)]
    pub allow_localhost_unverified: bool,

    /// Maximum requests per second (rate limit)
    #[arg(long, default_value_t = 25)]
    pub max_rps: u32,

    /// Maximum concurrent HTTP probes
    #[arg(long, default_value_t = 10)]
    pub concurrency: usize,

    /// Cumulative HTTP transaction timeout in milliseconds
    #[arg(long, default_value_t = 5000)]
    pub timeout: u64,

    /// Allow self-signed or invalid TLS certificates (dev/test only)
    #[arg(long)]
    pub insecure: bool,

    /// Run external supervised Nuclei scanner
    #[arg(long)]
    pub nuclei: bool,

    /// Custom request header in 'Key: Value' format (can be specified multiple times)
    #[arg(long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,

    /// Output report format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ApiArgs {
    /// Path to OpenAPI/Swagger specification file (.yaml, .yml, .json)
    pub spec_path: PathBuf,

    /// Target base URL for live API contract fuzzing (e.g. https://api.example.com)
    #[arg(long, value_name = "URL")]
    pub target: Option<String>,

    /// Enable active contract boundary mutation fuzzing
    #[arg(long, default_value_t = false)]
    pub fuzz: bool,

    /// Allow fuzzing potentially destructive HTTP methods (POST, PUT, DELETE, PATCH)
    #[arg(long, default_value_t = false)]
    pub allow_destructive: bool,

    /// Dry run: plan and display planned fuzzer payloads without transmitting HTTP requests
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Path to ScopeGate authorization file or target scope definition
    #[arg(long, value_name = "FILE")]
    pub scope: Option<PathBuf>,

    /// Scope authorization HMAC key for verified enterprise scans
    #[arg(long, value_name = "KEY", env = "AEGIX_SCOPE_KEY")]
    pub scope_key: Option<String>,

    /// Allow an unverified, loopback-only API fuzz run for local development
    #[arg(long)]
    pub allow_localhost_unverified: bool,

    /// Maximum requests per second to avoid triggering live rate limits
    #[arg(long, default_value_t = 25)]
    pub max_rps: u32,

    /// HTTP request timeout in milliseconds
    #[arg(long, default_value_t = 5000)]
    pub timeout: u64,

    /// Custom HTTP header to inject (repeatable, e.g. -H "Authorization: Bearer token")
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    pub headers: Vec<String>,

    /// Allow insecure TLS connections (skip certificate verification)
    #[arg(long, default_value_t = false)]
    pub insecure: bool,

    /// Execute Schemathesis property-based fuzzing via aegix-proc runner
    #[arg(long, default_value_t = false)]
    pub schemathesis: bool,

    /// Path to baseline snapshot file to suppress known issues
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Output report format: terminal, sarif, json
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct CloudArgs {
    /// Target cloud configuration file or directory to scan, or '-' for STDIN
    #[arg(default_value = ".")]
    pub target: PathBuf,

    /// Optional cloud provider filter: aws, gcp, azure, auto
    #[arg(long, default_value = "auto")]
    pub provider: String,

    /// Output report format: terminal, sarif, json
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional output file to write the audit results
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Path to baseline snapshot file to filter known findings
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Save discovered findings as a new baseline snapshot file
    #[arg(long, value_name = "FILE")]
    pub save_baseline: Option<PathBuf>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct IacArgs {
    /// Target IaC file, directory to scan, or '-' for STDIN
    #[arg(default_value = ".")]
    pub target: PathBuf,

    /// Output report format: terminal, sarif, json
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional output file to write the audit results
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Path to baseline snapshot file to filter known findings
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Save discovered findings as a new baseline snapshot file
    #[arg(long, value_name = "FILE")]
    pub save_baseline: Option<PathBuf>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct PipelineArgs {
    /// Target pipeline file, workflow, SLSA attestation, directory to scan, or '-' for STDIN
    #[arg(default_value = ".")]
    pub target: PathBuf,

    /// Optional target artifact to verify against SLSA provenance subject digests
    #[arg(short, long, value_name = "ARTIFACT_FILE")]
    pub artifact: Option<PathBuf>,

    /// Output report format: terminal, sarif, json
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional output file to write the audit results
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Path to baseline snapshot file to filter known findings
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Save discovered findings as a new baseline snapshot file
    #[arg(long, value_name = "FILE")]
    pub save_baseline: Option<PathBuf>,

    /// Trusted SLSA builder identities (multiple flags supported)
    #[arg(long, value_name = "BUILDER_URI")]
    pub trusted_builder: Vec<String>,

    /// JSON keyring of trusted SLSA builder public keys for DSSE signature verification
    #[arg(long, value_name = "FILE")]
    pub trusted_keyring: Option<PathBuf>,

    /// Expected official source repository URL to verify in SLSA materials
    #[arg(long, value_name = "REPO_URL")]
    pub expected_repo: Option<String>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct MobileArgs {
    /// Target mobile package (.apk, .ipa), manifest, plist, directory to scan, or '-' for STDIN
    #[arg(default_value = ".")]
    pub target: PathBuf,

    /// Enforce release mode security checks (escalates debuggable flags to errors)
    #[arg(long, default_value_t = false)]
    pub release: bool,

    /// Output report format: terminal, sarif, json
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional output file to write the audit results
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Path to baseline snapshot file to filter known findings
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Save discovered findings as a new baseline snapshot file
    #[arg(long, value_name = "FILE")]
    pub save_baseline: Option<PathBuf>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreatOutputFormat {
    Terminal,
    Sarif,
    Json,
    Navigator,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ThreatArgs {
    /// Path to SARIF v2.1.0 telemetry file or '-' for STDIN
    #[arg(default_value = "-")]
    pub input: PathBuf,

    /// Target MITRE ATT&CK Matrix Domain (enterprise, cloud, mobile, container)
    #[arg(short, long, default_value = "enterprise")]
    pub domain: String,

    /// Output report format: terminal, sarif, json, navigator
    #[arg(short, long, value_enum, default_value_t = ThreatOutputFormat::Terminal)]
    pub format: ThreatOutputFormat,

    /// Optional output file to write threat model or Navigator layer
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Path to baseline snapshot file to filter known findings
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Display MITRE ATT&CK terminal matrix only
    #[arg(long, default_value_t = false)]
    pub matrix: bool,

    /// Display STRIDE threat distribution cards only
    #[arg(long, default_value_t = false)]
    pub stride: bool,

    /// Layer name for the generated ATT&CK Navigator Layer
    #[arg(long, default_value = "Aegix Security Threat Matrix")]
    pub layer_name: String,
}

const INIT_GITIGNORE_BEGIN: &str = "# Aegix generated artifacts (begin)";
const INIT_GITIGNORE_END: &str = "# Aegix generated artifacts (end)";
const INIT_GITIGNORE_BODY: &str = "aegix.sarif\n";
const MAX_INIT_GITIGNORE_BYTES: u64 = 1024 * 1024;

const INIT_WORKFLOW_TEMPLATE: &str = r#"name: Aegix Security Scan

on:
  push:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    name: Scan
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Install Cosign
        uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4

      - name: Install Aegix
        env:
          AEGIX_VERSION: "__AEGIX_VERSION__"
        run: |
          # Pinned to the release tag; Aegix release tags are immutable.
          curl -fsSL "https://raw.githubusercontent.com/yusufjohn-shaik/AEGIX/v${AEGIX_VERSION}/install.sh" | sh
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"

      - name: Scan
        run: aegix scan . --format sarif --baseline .aegix-baseline.json > aegix.sarif

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: aegix.sarif
"#;

fn init_workflow() -> String {
    INIT_WORKFLOW_TEMPLATE.replace("__AEGIX_VERSION__", env!("CARGO_PKG_VERSION"))
}

/// Reject writes that would traverse a symlink inside the repository.
fn assert_init_path_is_safe(root: &Path, path: &Path) -> anyhow::Result<()> {
    let relative = path.strip_prefix(root).map_err(|_| {
        anyhow::anyhow!(
            "refusing to write outside the initialization directory '{}'",
            root.display()
        )
    })?;

    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!("refusing to write through symlink '{}'", current.display());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| format!("cannot inspect '{}'", current.display()));
            }
        }
    }
    Ok(())
}

fn resolve_machine_output(
    explicit: Option<&Path>,
    configured: Option<&Path>,
    terminal: bool,
) -> anyhow::Result<Option<PathBuf>> {
    if terminal {
        if explicit.is_some() {
            anyhow::bail!("--output requires a machine-readable --format");
        }
        return Ok(None);
    }

    Ok(explicit.or(configured).map(Path::to_path_buf))
}

/// Ceiling for SARIF/JSON telemetry and other text inputs read by the CLI.
const MAX_TEXT_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Read a text input path, or `-`, with a hard size ceiling.
fn read_text_input(path: &Path, max_bytes: u64) -> anyhow::Result<String> {
    if path == Path::new("-") {
        use std::io::Read as _;
        let mut buffer = String::new();
        std::io::stdin()
            .take(max_bytes + 1)
            .read_to_string(&mut buffer)?;
        if buffer.len() as u64 > max_bytes {
            anyhow::bail!("standard input exceeds the {} byte input limit", max_bytes);
        }
        return Ok(buffer);
    }

    read_to_string_bounded(path, max_bytes)
        .map_err(|error| anyhow::anyhow!("failed to read '{}': {error}", path.display()))
}

/// Write a report-like output while refusing symlinks and non-regular files.
fn write_text_output(path: &Path, content: &str) -> anyhow::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "refusing to write a report through symlink '{}'",
                path.display()
            );
        }
        if !meta.is_file() {
            anyhow::bail!("'{}' exists and is not a regular file", path.display());
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create '{}'", parent.display()))?;
        }
    }

    std::fs::write(path, content).with_context(|| format!("failed to write '{}'", path.display()))
}

fn bundle_store(store_override: Option<&Path>) -> anyhow::Result<aegix_bundle::BundleStore> {
    let root = match store_override {
        Some(path) => path.to_path_buf(),
        None => aegix_bundle::BundleStore::default_dir()
            .map_err(|error| anyhow::anyhow!("cannot resolve bundle store directory: {error}"))?,
    };
    Ok(aegix_bundle::BundleStore::new(root))
}

fn validate_bundle_payload(verified: &aegix_bundle::VerifiedBundle) -> anyhow::Result<usize> {
    match verified.kind {
        aegix_bundle::BundleKind::Advisories => {
            let database = parse_advisory_bundle(&verified.content)
                .map_err(|error| anyhow::anyhow!("invalid advisory bundle content: {error}"))?;
            Ok(database.advisories().len())
        }
        other => anyhow::bail!(
            "content bundle kind '{}' passed envelope verification but has no content schema validator in this build",
            other
        ),
    }
}

async fn fetch_bundle_bytes(raw_url: &str) -> anyhow::Result<Vec<u8>> {
    let url =
        Url::parse(raw_url).map_err(|error| anyhow::anyhow!("invalid bundle URL: {error}"))?;
    if url.scheme() != "https" {
        anyhow::bail!("bundle URL must use https:// (offline installs should use --bundle FILE)");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("bundle URL must not contain embedded credentials");
    }
    let max_bytes = aegix_bundle::MAX_ENVELOPE_BYTES as usize;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .gzip(false)
        .deflate(false)
        .user_agent(format!("aegix/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| anyhow::anyhow!("failed to build HTTP client: {error}"))?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|error| anyhow::anyhow!("failed to download bundle: {error}"))?;
    if !response.status().is_success() {
        anyhow::bail!(
            "bundle download failed with HTTP status {}",
            response.status()
        );
    }
    if let Some(length) = response.content_length() {
        if length > max_bytes as u64 {
            anyhow::bail!(
                "bundle download is {length} bytes, exceeding the {max_bytes} byte limit"
            );
        }
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| anyhow::anyhow!("failed to read bundle download: {error}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            anyhow::bail!("bundle download exceeds the {max_bytes} byte limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn run_db(args: &DbArgs) -> anyhow::Result<()> {
    use aegix_bundle::{verify_bundle, TrustStore, VerifyContext};

    let now = time::OffsetDateTime::now_utc();
    let ctx = VerifyContext::new(now, env!("CARGO_PKG_VERSION"));

    match &args.action {
        DbSubcommand::Update(update) => {
            let trust = TrustStore::load(args.keyring.as_deref())
                .map_err(|error| anyhow::anyhow!("failed to load bundle trust store: {error}"))?;
            let bytes = if let Some(bundle_path) = &update.bundle {
                aegix_core::read_bytes_bounded(bundle_path, aegix_bundle::MAX_ENVELOPE_BYTES)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "failed to read bundle '{}': {error}",
                            bundle_path.display()
                        )
                    })?
            } else if let Some(url) = &update.url {
                fetch_bundle_bytes(url).await?
            } else {
                anyhow::bail!("provide --bundle FILE for offline import or --url HTTPS_URL");
            };

            let verified = verify_bundle(&bytes, &trust, &ctx)
                .map_err(|error| anyhow::anyhow!("bundle verification failed: {error}"))?;
            let item_count = validate_bundle_payload(&verified)?;
            let store = bundle_store(args.store.as_deref())?;
            let outcome = store
                .install(&verified, &bytes, now)
                .map_err(|error| anyhow::anyhow!("bundle installation failed: {error}"))?;

            println!(
                "✅ Installed signed {} bundle v{} ({} item(s))",
                verified.kind, verified.version, item_count
            );
            println!("   Key:     {}", verified.keyid);
            println!("   Expires: {}", verified.expires_at_rfc3339());
            println!("   Store:   {}", store.root().display());
            if let Some(previous) = outcome.previous_version {
                println!("   Replaced v{previous}; previous bundle retained as last-known-good");
            }
            Ok(())
        }
        DbSubcommand::Verify(verify) => {
            let trust = TrustStore::load(args.keyring.as_deref())
                .map_err(|error| anyhow::anyhow!("failed to load bundle trust store: {error}"))?;
            let bytes =
                aegix_core::read_bytes_bounded(&verify.bundle, aegix_bundle::MAX_ENVELOPE_BYTES)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "failed to read bundle '{}': {error}",
                            verify.bundle.display()
                        )
                    })?;
            let verified = verify_bundle(&bytes, &trust, &ctx)
                .map_err(|error| anyhow::anyhow!("bundle verification failed: {error}"))?;
            let item_count = validate_bundle_payload(&verified)?;
            let store = bundle_store(args.store.as_deref())?;
            let previous = store
                .check_upgrade(&verified)
                .map_err(|error| anyhow::anyhow!("bundle anti-rollback check failed: {error}"))?;
            println!(
                "✅ Verified signed {} bundle v{} ({} item(s))",
                verified.kind, verified.version, item_count
            );
            println!("   Key:     {}", verified.keyid);
            println!("   Expires: {}", verified.expires_at_rfc3339());
            if let Some(previous) = previous {
                println!("   Would upgrade installed v{}", previous.version);
            } else {
                println!("   No installed {} bundle to upgrade", verified.kind);
            }
            Ok(())
        }
        DbSubcommand::Status => {
            let store = bundle_store(args.store.as_deref())?;
            let state = store
                .read_state()
                .map_err(|error| anyhow::anyhow!("failed to read bundle state: {error}"))?;
            println!("📦 Aegix content bundle store: {}", store.root().display());
            if state.bundles.is_empty() {
                let embedded = VulnerabilityDatabase::embedded().advisories().len();
                println!(
                    "   No signed content bundles installed (using embedded catalog: {embedded} advisories)."
                );
                return Ok(());
            }
            for record in state.bundles.values() {
                let expired = time::OffsetDateTime::parse(
                    &record.expires_at,
                    &time::format_description::well_known::Rfc3339,
                )
                .map(|expires| now >= expires)
                .unwrap_or(true);
                println!(
                    "   {} v{} | key {} | expires {}{}",
                    record.kind,
                    record.version,
                    record.keyid,
                    record.expires_at,
                    if expired { " (EXPIRED)" } else { "" }
                );
                println!("      content sha256:  {}", record.content_sha256);
                println!("      envelope sha256: {}", record.envelope_sha256);
                println!("      installed:       {}", record.installed_at);
                if let Some(previous) = record.previous_version {
                    println!(
                        "      last-known-good: v{previous} ({})",
                        record
                            .previous_bundle_file
                            .as_deref()
                            .unwrap_or("unknown file")
                    );
                }
            }
            Ok(())
        }
    }
}

/// Resolve the default OSV cache file path.
///
/// Order: `$XDG_CACHE_HOME/aegix/osv-cache.json`, then
/// `$HOME/.aegix/osv-cache.json` (or `%USERPROFILE%\.aegix\osv-cache.json`).
fn default_osv_cache_path() -> anyhow::Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("aegix").join("osv-cache.json"));
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".aegix").join("osv-cache.json"));
        }
    }
    anyhow::bail!("cannot determine default OSV cache path; pass --osv-cache FILE")
}

/// Combine the installed/embedded advisory database with cached OSV findings
/// for the packages that were actually scanned. Live entries are keyed by an
/// exact package coordinate, so only coordinates present in `packages` are
/// added.
fn database_with_osv_cache(
    base: &VulnerabilityDatabase,
    cache: &OsvCache,
    packages: &[aegix_sca::Package],
) -> VulnerabilityDatabase {
    use aegix_sca::normalize_package_name;
    use std::collections::HashSet;

    let mut advisories = base.advisories().to_vec();
    let mut seen: HashSet<(String, String, aegix_sca::Ecosystem, String)> = advisories
        .iter()
        .map(|advisory| {
            (
                advisory.id.clone(),
                normalize_package_name(advisory.ecosystem, &advisory.package_name),
                advisory.ecosystem,
                advisory.affected_range.clone(),
            )
        })
        .collect();
    for package in packages {
        for vulnerability in cache.find_vulnerabilities(package) {
            let key = (
                vulnerability.id.clone(),
                normalize_package_name(vulnerability.ecosystem, &vulnerability.package_name),
                vulnerability.ecosystem,
                vulnerability.affected_range.clone(),
            );
            if seen.insert(key) {
                advisories.push(vulnerability);
            }
        }
    }
    VulnerabilityDatabase::new(advisories)
}

/// Keep the first finding for each advisory/package coordinate/lockfile pair.
fn dedupe_sca_findings(report: &mut aegix_sca::ScaReport) {
    use std::collections::HashSet;
    let mut seen = HashSet::new();
    report.findings.retain(|finding| {
        seen.insert((
            finding.vulnerability.id.clone(),
            finding.package.name.clone(),
            finding.package.version.clone(),
            finding.lockfile.clone(),
        ))
    });
}

/// Load the installed signed advisory database when present and valid;
/// otherwise fall back to the embedded catalog with a clear warning.
fn installed_sca_database() -> VulnerabilityDatabase {
    match try_load_installed_sca_database() {
        Ok(Some(database)) => database,
        Ok(None) => VulnerabilityDatabase::embedded(),
        Err(error) => {
            eprintln!("warning: ignoring installed advisory bundle: {error}");
            VulnerabilityDatabase::embedded()
        }
    }
}

fn try_load_installed_sca_database() -> anyhow::Result<Option<VulnerabilityDatabase>> {
    use aegix_bundle::{BundleKind, BundleStore, TrustStore, VerifyContext};

    let root = BundleStore::default_dir()
        .map_err(|error| anyhow::anyhow!("cannot resolve bundle store: {error}"))?;
    let store = BundleStore::new(root);
    let state = store
        .read_state()
        .map_err(|error| anyhow::anyhow!("invalid bundle state: {error}"))?;
    if !state.bundles.contains_key(BundleKind::Advisories.as_str()) {
        return Ok(None);
    }
    let trust = TrustStore::load(None)
        .map_err(|error| anyhow::anyhow!("cannot load bundle trust store: {error}"))?;
    let ctx = VerifyContext::current(env!("CARGO_PKG_VERSION"));
    let loaded = store
        .load_active_verified(BundleKind::Advisories, &trust, &ctx, true)
        .map_err(|error| anyhow::anyhow!("installed bundle failed verification: {error}"))?
        .ok_or_else(|| anyhow::anyhow!("state references a missing advisories bundle"))?;
    if loaded.expired {
        eprintln!(
            "warning: installed advisory bundle v{} expired at {}; using last-known-good data (run `aegix db update`)",
            loaded.record.version, loaded.record.expires_at
        );
    }
    let database = parse_advisory_bundle(&loaded.verified.content).map_err(|error| {
        anyhow::anyhow!("installed advisory bundle has invalid content: {error}")
    })?;
    Ok(Some(database))
}

fn write_machine_output(payload: &str, path: Option<&Path>) -> anyhow::Result<()> {
    let Some(path) = path else {
        println!("{payload}");
        return Ok(());
    };

    write_text_output(path, &format!("{payload}\n"))?;
    eprintln!("✅ Wrote report to {}", path.display());
    Ok(())
}

fn write_init_file(path: &Path, content: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create '{}'", parent.display()))?;
    }
    std::fs::write(path, content).with_context(|| format!("failed to write '{}'", path.display()))
}

fn add_init_gitignore(path: &Path, existing: Option<String>) -> anyhow::Result<bool> {
    let mut content = existing.unwrap_or_default();
    if content.contains(INIT_GITIGNORE_BEGIN) {
        return Ok(false);
    }
    if !content.is_empty() {
        if !content.ends_with('\n') {
            content.push('\n');
        }
        content.push('\n');
    }
    content.push_str(INIT_GITIGNORE_BEGIN);
    content.push('\n');
    content.push_str(INIT_GITIGNORE_BODY);
    content.push_str(INIT_GITIGNORE_END);
    content.push('\n');
    write_init_file(path, &content)?;
    Ok(true)
}

fn run_init(args: &InitArgs) -> anyhow::Result<()> {
    let requested = &args.path;
    let meta = std::fs::symlink_metadata(requested)
        .with_context(|| format!("cannot access '{}'", requested.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "refusing to initialize symlinked directory '{}'",
            requested.display()
        );
    }
    if !meta.is_dir() {
        anyhow::bail!("'{}' is not a directory", requested.display());
    }

    let root = requested
        .canonicalize()
        .with_context(|| format!("cannot resolve '{}'", requested.display()))?;

    let config_path = root.join("aegix.yaml");
    let baseline_path = root.join(".aegix-baseline.json");
    let workflow_path = root.join(".github").join("workflows").join("aegix.yml");
    let gitignore_path = root.join(".gitignore");

    let mut generated = vec![config_path.clone(), baseline_path.clone()];
    if !args.no_ci {
        generated.push(workflow_path.clone());
    }

    // Preflight every generated path before writing anything, so a refusal
    // cannot leave a half-initialized repository.
    for path in &generated {
        assert_init_path_is_safe(&root, path)?;
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!("refusing to write through symlink '{}'", path.display());
            }
            Ok(meta) if !meta.is_file() => {
                anyhow::bail!("'{}' exists and is not a regular file", path.display());
            }
            Ok(_) if !args.force => {
                anyhow::bail!(
                    "'{}' already exists; rerun with --force to overwrite",
                    path.display()
                );
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("cannot inspect '{}'", path.display()));
            }
        }
    }

    assert_init_path_is_safe(&root, &gitignore_path)?;
    let existing_gitignore = match std::fs::symlink_metadata(&gitignore_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!(
                "refusing to write through symlink '{}'",
                gitignore_path.display()
            );
        }
        Ok(meta) if !meta.is_file() => {
            anyhow::bail!(
                "'{}' exists and is not a regular file",
                gitignore_path.display()
            );
        }
        Ok(_) => Some(
            read_to_string_bounded(&gitignore_path, MAX_INIT_GITIGNORE_BYTES)
                .with_context(|| format!("failed to read '{}'", gitignore_path.display()))?,
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("cannot inspect '{}'", gitignore_path.display()));
        }
    };

    let config_yaml = serde_norway::to_string(&AegixConfig::default())
        .context("failed to serialize the default Aegix configuration")?;

    write_init_file(&config_path, &config_yaml)?;
    AegixBaseline::new()
        .save_to_path(&baseline_path)
        .with_context(|| format!("failed to write '{}'", baseline_path.display()))?;
    if !args.no_ci {
        write_init_file(&workflow_path, &init_workflow())?;
    }
    let gitignore_updated = add_init_gitignore(&gitignore_path, existing_gitignore)?;

    println!("✅ Initialized Aegix in {}", requested.display());
    println!("   aegix.yaml");
    println!("   .aegix-baseline.json");
    if !args.no_ci {
        println!("   .github/workflows/aegix.yml");
    }
    if gitignore_updated {
        println!("   .gitignore (added aegix.sarif)");
    }
    println!();
    println!("Next steps:");
    println!("  1. Review aegix.yaml and commit the generated files.");
    println!("  2. Run: aegix scan .");
    println!(
        "  3. After reviewing existing findings, refresh the baseline:\n     aegix scan . --save-baseline .aegix-baseline.json"
    );
    Ok(())
}

fn parse_ports_spec(spec: &str) -> anyhow::Result<Vec<u16>> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("top100") {
        return Ok(DEFAULT_TOP_PORTS.iter().map(|(p, _)| *p).collect());
    }
    if let Some((start_s, end_s)) = spec.split_once('-') {
        let start = start_s.trim().parse::<u16>().map_err(|_| {
            anyhow::anyhow!(
                "Invalid port range start '{start_s}': must be an integer between 1 and 65535"
            )
        })?;
        let end = end_s.trim().parse::<u16>().map_err(|_| {
            anyhow::anyhow!(
                "Invalid port range end '{end_s}': must be an integer between 1 and 65535"
            )
        })?;
        if start == 0 || end == 0 {
            anyhow::bail!("Port numbers must be between 1 and 65535 (got 0)");
        }
        if start > end {
            anyhow::bail!("Invalid port range: start port {start} is greater than end port {end}");
        }
        return Ok((start..=end).collect());
    }

    let mut ports = Vec::new();
    for token in spec.split(',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let p = t.parse::<u16>().map_err(|_| {
            anyhow::anyhow!("Invalid port '{t}': must be an integer between 1 and 65535")
        })?;
        if p == 0 {
            anyhow::bail!("Port numbers must be between 1 and 65535 (got 0)");
        }
        ports.push(p);
    }

    if ports.is_empty() {
        anyhow::bail!("No valid ports specified in '{spec}'");
    }

    Ok(ports)
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditFormat {
    Terminal,
    Sarif,
    Json,
    Cyclonedx,
    Spdx,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceFormat {
    Terminal,
    Mermaid,
    Json,
    Sarif,
}

#[derive(Args, Debug, PartialEq)]
pub struct TraceArgs {
    /// Target repository path or SARIF file to construct Attack Path Graph
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Optional path to SARIF v2.1.0 telemetry file or '-' for STDIN
    #[arg(long, value_name = "FILE")]
    pub input: Option<PathBuf>,

    /// Output report format: terminal, mermaid, json, sarif
    #[arg(short, long, value_enum, default_value_t = TraceFormat::Terminal)]
    pub format: TraceFormat,

    /// Optional output file to write the results
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Maximum traversal depth (hop count)
    #[arg(long, default_value_t = 10)]
    pub max_depth: usize,

    /// Minimum path risk score threshold to report (0.0 to 100.0)
    #[arg(long, default_value_t = 0.0)]
    pub min_risk: f64,

    /// Compounding path risk threshold to trigger exit code 1
    #[arg(long, default_value_t = 70.0)]
    pub fail_on: f64,

    /// Path to baseline snapshot file to filter known findings
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Save discovered findings as a new baseline snapshot file
    #[arg(long, value_name = "FILE")]
    pub save_baseline: Option<PathBuf>,
}

impl Eq for TraceArgs {}

#[derive(Args, Debug, PartialEq)]
pub struct RiskArgs {
    /// Target Cargo workspace directory or SARIF report file
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Optional path to SARIF v2.1.0 telemetry file or '-' for STDIN
    #[arg(long, value_name = "FILE")]
    pub input: Option<PathBuf>,

    /// Output report format: terminal, sarif, json
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal)]
    pub format: OutputFormat,

    /// Optional output file to write the prioritized results
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Minimum Tri-Factor score threshold to display (0.0 to 10.0)
    #[arg(long, default_value_t = 0.0)]
    pub min_score: f64,

    /// Minimum Tri-Factor score among non-suppressed findings to trigger exit code 1
    #[arg(long, default_value_t = 2.5)]
    pub fail_on: f64,

    /// Include unreachable/suppressed findings in output
    #[arg(long, default_value_t = false)]
    pub show_suppressed: bool,

    /// Skip spawning `cargo metadata` and use pure-Rust Cargo.toml/Cargo.lock fallback
    #[arg(long, default_value_t = false)]
    pub no_cargo_metadata: bool,

    /// Optional offline JSON EPSS database override file
    #[arg(long, value_name = "FILE")]
    pub epss_db: Option<PathBuf>,

    /// Path to baseline snapshot file to suppress known findings
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Save discovered findings as a new baseline snapshot file
    #[arg(long, value_name = "FILE")]
    pub save_baseline: Option<PathBuf>,
}

impl Eq for RiskArgs {}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct FixArgs {
    /// Target file or directory for automated remediation
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Apply synthesized patches to disk (review the dry-run diff first)
    #[arg(long)]
    pub auto: bool,

    /// Perform a dry-run and print unified diffs to stdout
    #[arg(long)]
    pub dry_run: bool,

    /// Optional path to SARIF v2.1.0 telemetry file to guide remediation
    #[arg(long, value_name = "FILE")]
    pub sarif: Option<PathBuf>,

    /// Filter specific rule IDs to remediate (comma-separated, e.g. 'CG-SQLI-001,CG-CMDI-001')
    #[arg(long, value_delimiter = ',')]
    pub rules: Option<Vec<String>>,

    /// Target language override (python, javascript, go, rust)
    #[arg(long)]
    pub lang: Option<String>,

    /// Output unified diff to a specified patch file
    #[arg(short, long, value_name = "FILE")]
    pub output_diff: Option<PathBuf>,

    /// Generate eradication unit tests for eradicated vulnerabilities
    #[arg(long, default_value_t = true)]
    pub write_tests: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct ReportArgs {
    /// Target directory or SARIF file to generate executive report for
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Optional path to input SARIF v2.1.0 report file
    #[arg(long, value_name = "FILE")]
    pub sarif: Option<PathBuf>,

    /// Optional output file path for standalone executive HTML/print report
    #[arg(long, value_name = "FILE")]
    pub html: Option<PathBuf>,

    /// Optional output file path for executive JSON report
    #[arg(long, value_name = "FILE")]
    pub json: Option<PathBuf>,

    /// Suppress ANSI terminal dashboard output to stdout
    #[arg(long, default_value_t = false)]
    pub no_terminal: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct McpArgs {
    /// Run MCP JSON-RPC protocol over standard I/O (stdio)
    #[arg(long, default_value_t = true)]
    pub stdio: bool,

    /// Workspace root directory that MCP tool paths are confined to (defaults to current directory)
    #[arg(long, value_name = "DIR")]
    pub workspace: Option<PathBuf>,

    /// Allow MCP tools to write remediation patches to disk (read-only by default)
    #[arg(long)]
    pub allow_write: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct DistArgs {
    #[command(subcommand)]
    pub action: DistSubcommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum DistSubcommand {
    /// Build deterministic release archive (.tar.gz) from binary and assets
    Build {
        /// Target binary file path (e.g. target/release/aegix)
        #[arg(short, long)]
        binary: PathBuf,

        /// Target triple architecture (defaults to host triple)
        #[arg(short, long)]
        triple: Option<String>,

        /// Output .tar.gz archive destination path
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Additional file to include at the archive root (repeatable)
        #[arg(long, value_name = "FILE", action = clap::ArgAction::Append)]
        include: Vec<PathBuf>,
    },

    /// Generate release-manifest.json from directory containing release assets
    Manifest {
        /// Target directory containing built release archives
        #[arg(default_value = ".")]
        dir: PathBuf,

        /// Release version string (defaults to current version)
        #[arg(long)]
        version: Option<String>,

        /// Output path for release-manifest.json
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Verify cryptographic hashes and integrity of assets against a release manifest
    Verify {
        /// Path to release-manifest.json
        #[arg(short, long)]
        manifest: PathBuf,

        /// Base directory containing assets referenced in manifest
        #[arg(default_value = ".")]
        dir: PathBuf,
    },

    /// Synthesize packaging definitions (Homebrew, Debian control, RPM spec, Dockerfile)
    Package {
        /// Format: 'homebrew', 'debian', 'rpm', or 'dockerfile'
        #[arg(short, long, default_value = "homebrew")]
        format: String,

        /// Version override
        #[arg(long)]
        version: Option<String>,

        /// SHA256 digest override
        #[arg(short, long)]
        sha256: Option<String>,

        /// Download archive URL override
        #[arg(short, long)]
        url: Option<String>,

        /// Output file path (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Args, Debug, PartialEq, Eq)]
pub struct UpdateArgs {
    /// Path to release-manifest.json (for offline staged update)
    #[arg(short, long)]
    pub manifest: Option<PathBuf>,

    /// Path to staged replacement binary
    #[arg(short, long)]
    pub binary: Option<PathBuf>,

    /// Check update availability and print status without applying
    #[arg(long)]
    pub check: bool,

    /// Force update even if environment warnings exist
    #[arg(long)]
    pub force: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    Sarif,
    Json,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Load layered configuration. An explicitly requested file must never fail
    // silently: the scan would otherwise run with defaults while the user
    // believes their configuration is active.
    let config = match aegix_core::config::AegixConfig::load_layered_detailed(cli.config.as_deref())
    {
        Ok(loaded) => {
            for warning in loaded.warnings {
                eprintln!("warning: {warning}");
            }
            loaded.config
        }
        Err(err) => {
            if let Some(path) = cli.config.as_ref() {
                return Err(anyhow::anyhow!(
                    "failed to load configuration '{}': {err}",
                    path.display()
                ));
            }
            eprintln!("warning: ignoring aegix.yaml: {err}");
            AegixConfig::default()
        }
    };

    let log_level = if cli.quiet {
        Level::ERROR
    } else if cli.verbose {
        Level::DEBUG
    } else {
        match config.general.log_level.parse() {
            Ok(level) => level,
            Err(_) => {
                eprintln!(
                    "warning: invalid log_level '{}' in configuration; using info",
                    config.general.log_level
                );
                Level::INFO
            }
        }
    };

    let subscriber = FmtSubscriber::builder()
        .with_max_level(log_level)
        .with_target(false)
        .with_writer(std::io::stderr)
        .finish();

    let _ = tracing::subscriber::set_global_default(subscriber);

    match cli.command {
        Some(Commands::Init(args)) => {
            run_init(&args)?;
        }
        Some(Commands::Scan(args)) => {
            let run_sast = !args.secrets_only && !args.container_only;
            let run_secrets = !args.no_secrets && !args.container_only;
            let run_container = !args.no_container && !args.secrets_only;

            if args.staged && args.container_only {
                anyhow::bail!(
                    "--staged cannot be combined with --container-only: staged scanning covers source and secret findings"
                );
            }

            let mut sast_findings = Vec::new();
            let sast_engine = NativeRuleEngine::default();
            let secret_engine = SecretEngine::default().with_excluded_paths(args.exclude.clone());
            let mut secret_findings = Vec::new();

            if args.staged {
                let (staged_sast, staged_secrets) = staged::scan_staged(
                    &args.path,
                    &args.exclude,
                    args.min_severity.as_deref(),
                    &sast_engine,
                    &secret_engine,
                    run_sast,
                    run_secrets,
                )
                .await?;
                sast_findings = staged_sast;
                secret_findings = staged_secrets;
            } else {
                if run_sast {
                    let mut ctx = ScanContext::new(&args.path);
                    ctx.excluded_paths.extend(args.exclude.iter().cloned());
                    if let Some(ref sev) = args.min_severity {
                        ctx = ctx.with_min_severity(Some(sev.clone()));
                    }
                    sast_findings = sast_engine.analyze(&ctx).await?;
                }

                if run_secrets {
                    let raw_secrets = secret_engine.scan_path(&args.path).await?;
                    secret_findings = secret_engine.to_sarif(&raw_secrets);
                }
            }

            let container_engine = ContainerEngine::new();
            let mut container_sarif = Vec::new();
            if run_container && !args.staged {
                let path_str = args.path.to_string_lossy();
                if path_str.ends_with(".tar")
                    || path_str.ends_with(".tar.gz")
                    || path_str.ends_with(".tgz")
                {
                    if let Ok(report) = container_engine.scan_image_archive(&args.path).await {
                        container_sarif = container_engine.to_sarif(&report);
                    }
                } else if let Ok(df_findings) = container_engine.scan_dockerfile(&args.path).await {
                    let report = ContainerAuditReport {
                        dockerfile_findings: df_findings,
                        packages: Vec::new(),
                    };
                    container_sarif = container_engine.to_sarif(&report);
                }
            }

            let mut all_findings: Vec<SarifResult> = sast_findings
                .into_iter()
                .chain(secret_findings)
                .chain(container_sarif)
                .collect();

            // Save baseline snapshot if requested
            if let Some(ref save_path) = args.save_baseline {
                let baseline = AegixBaseline::from_results(&all_findings);
                baseline.save_to_path(save_path)?;
                if args.format == OutputFormat::Terminal {
                    println!(
                        "💾 Saved baseline snapshot with {} finding(s) to {}",
                        baseline.total_findings,
                        save_path.display()
                    );
                }
            }

            // Filter against baseline snapshot if requested
            let mut suppressed_count = 0;
            if let Some(ref baseline_path) = args.baseline {
                let baseline = AegixBaseline::load_from_path(baseline_path)?;
                suppressed_count = baseline.filter_results(&mut all_findings);
            }

            let output = resolve_machine_output(
                args.output.as_deref(),
                config.reporting.output_file.as_deref(),
                args.format == OutputFormat::Terminal,
            )?;

            if args.format == OutputFormat::Sarif && !config.reporting.sarif_enabled {
                anyhow::bail!(
                    "SARIF output is disabled by reporting.sarif_enabled in the configuration"
                );
            }

            match args.format {
                OutputFormat::Sarif | OutputFormat::Json => {
                    let mut log = SarifLog::new("Aegix Scanner", env!("CARGO_PKG_VERSION"));
                    if run_sast {
                        for rule in sast_engine.rules() {
                            log.add_rule(ReportingDescriptor {
                                id: rule.id.clone(),
                                name: Some(rule.name.clone()),
                                short_description: Message {
                                    text: rule.message.clone(),
                                },
                                full_description: None,
                                help_uri: Some(rule.help_uri.clone()),
                            });
                        }
                    }
                    if run_secrets {
                        for rule in secret_engine.rules() {
                            log.add_rule(ReportingDescriptor {
                                id: rule.id.clone(),
                                name: Some(rule.provider.clone()),
                                short_description: Message {
                                    text: rule.description.clone(),
                                },
                                full_description: None,
                                help_uri: Some(
                                    "https://github.com/yusufjohn-shaik/AEGIX".to_string(),
                                ),
                            });
                        }
                    }
                    if run_container {
                        let container_rules = [
                            (
                                "CG-CONT-001",
                                "Root User Execution",
                                "Container process runs as root. Specify a non-root USER directive.",
                            ),
                            (
                                "CG-CONT-002",
                                "Untagged Base Image",
                                "Base image is untagged or pinned to mutable 'latest' tag.",
                            ),
                            (
                                "CG-CONT-003",
                                "Curl/Wget to Shell",
                                "Dangerous pipe from curl/wget to shell execution detected.",
                            ),
                            (
                                "CG-CONT-004",
                                "Exposed Secret in ENV/ARG",
                                "Potential hardcoded secret or API credential in ENV/ARG directive.",
                            ),
                            (
                                "CG-CONT-005",
                                "Missing Healthcheck",
                                "Container image is missing a HEALTHCHECK instruction.",
                            ),
                            (
                                "CG-CONT-006",
                                "Sudo in Container",
                                "Unnecessary use of sudo inside container build step.",
                            ),
                            (
                                "CG-CONT-007",
                                "ADD instead of COPY",
                                "ADD used for local non-archive file transfer instead of COPY.",
                            ),
                            (
                                "CG-CONT-008",
                                "Apt-Get Without Clean",
                                "apt-get install without cache cleaning retains temporary package indexes.",
                            ),
                        ];
                        for (id, name, desc) in container_rules {
                            log.add_rule(ReportingDescriptor {
                                id: id.to_string(),
                                name: Some(name.to_string()),
                                short_description: Message {
                                    text: desc.to_string(),
                                },
                                full_description: None,
                                help_uri: Some(
                                    "https://github.com/yusufjohn-shaik/AEGIX".to_string(),
                                ),
                            });
                        }
                    }
                    for finding in all_findings {
                        log.add_result(finding);
                    }
                    let payload = serde_json::to_string_pretty(&log)?;
                    write_machine_output(&payload, output.as_deref())?;
                }
                OutputFormat::Terminal => {
                    println!("🛡️  Aegix Scanner v{}", env!("CARGO_PKG_VERSION"));
                    println!(
                        "Target: {}",
                        sanitize_terminal(&args.path.display().to_string(), 500)
                    );
                    if args.baseline.is_some() && suppressed_count > 0 {
                        println!(
                            "ℹ️  Baseline active: {} pre-existing finding(s) suppressed.",
                            suppressed_count
                        );
                    }
                    println!("{:-<80}", "");

                    if all_findings.is_empty() {
                        if suppressed_count > 0 {
                            println!(
                                "✅ No new security vulnerabilities or regressions detected ({} suppressed by baseline).",
                                suppressed_count
                            );
                        } else {
                            println!("✅ No security vulnerabilities, leaked credentials, or container misconfigurations detected.");
                        }
                    } else {
                        println!("Found {} security alert(s):", all_findings.len());
                        println!();
                        for f in &all_findings {
                            let loc_str = if let Some(loc) = f.locations.first() {
                                if let Some(phys) = &loc.physical_location {
                                    if let Some(reg) = &phys.region {
                                        format!(
                                            "{}:{}:{}",
                                            phys.artifact_location.uri,
                                            reg.start_line,
                                            reg.start_column.unwrap_or(1)
                                        )
                                    } else {
                                        phys.artifact_location.uri.clone()
                                    }
                                } else {
                                    "-".to_string()
                                }
                            } else {
                                "-".to_string()
                            };

                            let sev_label = match f.level {
                                SarifLevel::Error => "🔴 ERROR",
                                SarifLevel::Warning => "🟡 WARN ",
                                SarifLevel::Note => "🔵 NOTE ",
                                SarifLevel::None => "⚪ NONE ",
                            };

                            println!(
                                "{} [{}] {}",
                                sev_label,
                                sanitize_terminal(&f.rule_id, 200),
                                sanitize_terminal(&loc_str, 500)
                            );
                            println!("   └── {}", sanitize_terminal(&f.message.text, 2000));
                            if let Some(conf) = f.confidence {
                                println!("   └── Confidence: {}", conf);
                            }
                            if let Some(fps) = &f.partial_fingerprints {
                                if let Some(hash) = fps.get(aegix_core::sarif::FINGERPRINT_KEY) {
                                    let preview = if hash.len() > 16 { &hash[..16] } else { hash };
                                    println!(
                                        "   └── Fingerprint: {}",
                                        sanitize_terminal(preview, 64)
                                    );
                                }
                            }
                        }
                    }
                    println!("{:-<80}", "");
                }
            }
        }
        Some(Commands::Audit(args)) => {
            let target_path = Path::new(&args.target);
            let base_database = installed_sca_database();
            let mut sca_engine = ScaEngine::with_database(base_database.clone());
            let mut report = sca_engine.scan(target_path).await?;

            if args.osv {
                let cache_path = match &args.osv_cache {
                    Some(path) => path.clone(),
                    None => default_osv_cache_path()?,
                };
                let mut cache = OsvCache::load(&cache_path).map_err(|error| {
                    anyhow::anyhow!(
                        "failed to load OSV cache '{}': {error}",
                        cache_path.display()
                    )
                })?;
                let client = if args.osv_offline {
                    None
                } else {
                    Some(OsvClient::new(&args.osv_url)?)
                };
                let now = time::OffsetDateTime::now_utc();
                let sync = cache
                    .sync(&report.packages, client.as_ref(), args.osv_offline, now)
                    .await;
                for warning in &sync.warnings {
                    eprintln!("warning: {}", sanitize_terminal(warning, 500));
                }
                if sync.modified {
                    cache.save(&cache_path).map_err(|error| {
                        anyhow::anyhow!(
                            "failed to save OSV cache '{}': {error}",
                            cache_path.display()
                        )
                    })?;
                }
                eprintln!(
                    "OSV sync: {} package(s) | {} cache hit(s), {} refreshed, {} stale fallback(s), {} missing | cache: {} (last updated: {})",
                    sync.total_packages,
                    sync.cache_hits,
                    sync.refreshed,
                    sync.stale_fallbacks,
                    sync.missing,
                    cache_path.display(),
                    cache.last_updated().as_deref().unwrap_or("never")
                );
                let merged = database_with_osv_cache(&base_database, &cache, &report.packages);
                sca_engine = ScaEngine::with_database(merged);
                report = sca_engine.scan(target_path).await?;
                dedupe_sca_findings(&mut report);
            }

            let output = resolve_machine_output(
                args.output.as_deref(),
                config.reporting.output_file.as_deref(),
                args.format == AuditFormat::Terminal,
            )?;

            if args.format == AuditFormat::Sarif && !config.reporting.sarif_enabled {
                anyhow::bail!(
                    "SARIF output is disabled by reporting.sarif_enabled in the configuration"
                );
            }

            match args.format {
                AuditFormat::Cyclonedx => {
                    let project_name = target_path
                        .file_name()
                        .and_then(|f| f.to_str())
                        .unwrap_or("project");
                    let cyclonedx_json = generate_cyclonedx_json(project_name, &report.packages)?;
                    write_machine_output(&cyclonedx_json, output.as_deref())?;
                }
                AuditFormat::Spdx => {
                    let project_name = target_path
                        .file_name()
                        .and_then(|f| f.to_str())
                        .unwrap_or("project");
                    let spdx_json = generate_spdx_json(project_name, &report.packages)?;
                    write_machine_output(&spdx_json, output.as_deref())?;
                }
                AuditFormat::Sarif | AuditFormat::Json => {
                    let sarif_log = sca_engine.to_sarif_log(&report);
                    let payload = serde_json::to_string_pretty(&sarif_log)?;
                    write_machine_output(&payload, output.as_deref())?;
                }
                AuditFormat::Terminal => {
                    println!(
                        "🛡️  Aegix SCA & Supply Chain Auditor v{}",
                        env!("CARGO_PKG_VERSION")
                    );
                    println!(
                        "Target: {}",
                        sanitize_terminal(&target_path.display().to_string(), 500)
                    );
                    println!(
                        "Scanned {} lockfile(s) | Total dependencies: {} ({} direct, {} transitive)",
                        report.lockfiles_scanned.len(),
                        report.total_packages,
                        report.direct_dependencies,
                        report.transitive_dependencies
                    );
                    println!("{:-<80}", "");

                    if report.findings.is_empty() {
                        println!("✅ No known supply-chain vulnerabilities found in dependencies.");
                    } else {
                        println!(
                            "Found {} vulnerable dependency alert(s):",
                            report.findings.len()
                        );
                        println!();
                        for finding in &report.findings {
                            let sev_label = if finding.vulnerability.cvss >= 9.0 {
                                "🔴 CRITICAL"
                            } else if finding.vulnerability.cvss >= 7.0 {
                                "🔴 HIGH    "
                            } else if finding.vulnerability.cvss >= 4.0 {
                                "🟡 MEDIUM  "
                            } else {
                                "🔵 LOW     "
                            };

                            let dep_type = if finding.package.is_direct {
                                "Direct"
                            } else {
                                "Transitive"
                            };

                            println!(
                                "{} [{}] {}@{} ({:?})",
                                sev_label,
                                sanitize_terminal(&finding.vulnerability.id, 200),
                                sanitize_terminal(&finding.package.name, 200),
                                sanitize_terminal(&finding.package.version, 100),
                                finding.package.ecosystem
                            );
                            println!(
                                "   └── {}",
                                sanitize_terminal(&finding.vulnerability.summary, 2000)
                            );
                            println!(
                                "   └── CVSS: {:.1} | EPSS: {:.2} | Reachability: {:.1} ({}) | Tri-Factor: {:.2}",
                                finding.vulnerability.cvss,
                                finding.vulnerability.epss,
                                finding.reachability,
                                dep_type,
                                finding.tri_factor_score
                            );
                            let location = match finding.package.line {
                                Some(line) => {
                                    format!("{}:{}", finding.lockfile.display(), line)
                                }
                                None => finding.lockfile.display().to_string(),
                            };
                            if !location.is_empty() {
                                println!("   └── Location: {}", sanitize_terminal(&location, 500));
                            }
                            if let Some(ref fixed) = finding.vulnerability.fixed_version {
                                println!(
                                    "   └── Remediation: Upgrade to {} or later",
                                    sanitize_terminal(fixed, 200)
                                );
                            }
                        }
                    }
                    println!("{:-<80}", "");
                }
            }
        }
        Some(Commands::Db(args)) => {
            run_db(&args).await?;
        }
        Some(Commands::Scope(args)) => match args.command {
            ScopeCommands::Sign(args) => {
                let content = read_text_input(&args.scope, MAX_TEXT_INPUT_BYTES).map_err(|e| {
                    anyhow::anyhow!(
                        "Failed to read scope file '{}': {}",
                        args.scope.display(),
                        e
                    )
                })?;
                let mut scope: SecurityScope = serde_norway::from_str(&content)
                    .map_err(|e| anyhow::anyhow!("Invalid scope YAML: {}", e))?;
                let signature = generate_scope_hmac(&scope, args.key.as_bytes());
                scope.signature = Some(signature.clone());

                if args.write {
                    let yaml = serde_norway::to_string(&scope)
                        .map_err(|e| anyhow::anyhow!("Failed to serialize scope: {}", e))?;
                    write_text_output(&args.scope, &yaml).map_err(|e| {
                        anyhow::anyhow!(
                            "Failed to write scope file '{}': {}",
                            args.scope.display(),
                            e
                        )
                    })?;
                    println!(
                        "✅ Signed '{}' and wrote the signature back.",
                        args.scope.display()
                    );
                } else {
                    println!("{signature}");
                    println!(
                        "\nAdd this line to {}:\nsignature: \"{}\"",
                        args.scope.display(),
                        signature
                    );
                }
            }
            ScopeCommands::Verify(args) => {
                let gate = ScopeGate::from_file(&args.scope)?;
                verify_scope_hmac(&gate.scope, args.key.as_bytes())?;
                println!(
                    "✅ Scope '{}' signature verified for engagement '{}'.",
                    args.scope.display(),
                    gate.scope.engagement_id
                );
            }
        },
        Some(Commands::Recon(args)) => {
            let gate = if args.allow_localhost_unverified {
                ScopeGate::localhost_unverified()
            } else {
                if !args.scope.exists() {
                    anyhow::bail!(
                        "Scope file not found at '{}'. Network reconnaissance strictly requires cryptographic Proof-of-Authorization via .security-scope.yaml.",
                        args.scope.display()
                    );
                }
                let key = args.scope_key.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "Network reconnaissance requires --scope-key (or AEGIX_SCOPE_KEY) to verify the scope HMAC. Use --allow-localhost-unverified only for loopback development targets."
                    )
                })?;
                ScopeGate::from_file_verified(&args.scope, key.as_bytes())?
            };

            let parsed_ports = parse_ports_spec(&args.ports)?;
            let engine = NetworkEngine::new(gate)
                .with_concurrency(args.concurrency)
                .with_timeout(std::time::Duration::from_millis(args.timeout))
                .with_nmap(args.nmap)
                .with_process_limits(
                    config.process.timeout_seconds,
                    config.process.max_output_bytes,
                );

            let report = engine.scan(&args.target, &parsed_ports).await?;

            match args.format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Sarif => {
                    let sarif = report.sarif.unwrap_or_else(|| {
                        SarifLog::new("Aegix Network Recon Engine", env!("CARGO_PKG_VERSION"))
                    });
                    println!("{}", serde_json::to_string_pretty(&sarif)?);
                }
                OutputFormat::Terminal => {
                    println!(
                        "🛡️  Aegix Network Reconnaissance Engine v{}",
                        env!("CARGO_PKG_VERSION")
                    );
                    if let Some(ref eng) = report.engagement_id {
                        println!("Engagement: {}", sanitize_terminal(eng, 300));
                    }
                    println!(
                        "Target: {} (Pinned IP: {})",
                        sanitize_terminal(&report.target, 500),
                        sanitize_terminal(&report.pinned_ip, 100)
                    );
                    println!(
                        "Scanned: {} ports | Discovered Open: {} | Duration: {} ms",
                        report.scanned_ports, report.open_ports, report.duration_ms
                    );
                    println!("{:-<80}", "");

                    if report.findings.is_empty() {
                        println!("✅ No ports responded to connection attempts.");
                    } else {
                        println!("{:<10} {:<10} {:<15} BANNER", "PORT", "STATE", "SERVICE");
                        println!("{:-<80}", "");
                        for f in &report.findings {
                            if f.status == aegix_net::PortStatus::Open {
                                let port_proto = format!("{}/{}", f.port, f.protocol);
                                let banner = f.banner.as_deref().unwrap_or("-");
                                println!(
                                    "{:<10} {:<10} {:<15} {}",
                                    sanitize_terminal(&port_proto, 32),
                                    sanitize_terminal(&f.status.to_string(), 32),
                                    sanitize_terminal(&f.service, 100),
                                    sanitize_terminal(banner, 500)
                                );
                            }
                        }
                    }
                    println!("{:-<80}", "");
                }
            }
        }
        Some(Commands::Dast(args)) => {
            let normalized_target = if !args.target.contains("://") {
                format!("http://{}", args.target)
            } else {
                args.target.clone()
            };
            let target_url = Url::parse(&normalized_target)
                .map_err(|e| anyhow::anyhow!("Invalid target URL '{}': {}", args.target, e))?;

            let gate = if args.allow_localhost_unverified {
                ScopeGate::localhost_unverified()
            } else {
                let scope_path = args.scope.as_ref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "Dynamic scanning requires --scope and --scope-key. Use --allow-localhost-unverified only for loopback development targets."
                    )
                })?;
                if !scope_path.exists() {
                    anyhow::bail!(
                        "Scope file not found at '{}'. Dynamic scanning strictly requires authorization via .security-scope.yaml.",
                        scope_path.display()
                    );
                }
                let key = args.scope_key.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "Dynamic scanning requires --scope-key (or AEGIX_SCOPE_KEY) to verify the scope HMAC."
                    )
                })?;
                ScopeGate::from_file_verified(scope_path, key.as_bytes())?
            };

            let mut dast_target = DastTarget::new(target_url.clone()).with_insecure(args.insecure);
            for h in &args.headers {
                if let Some((k, v)) = h.split_once(':') {
                    dast_target = dast_target.with_header(k.trim(), v.trim());
                }
            }

            let engine = DastEngine::new()
                .with_concurrency(args.concurrency)
                .with_timeout_ms(args.timeout)
                .with_max_rps(args.max_rps)
                .with_nuclei(args.nuclei)
                .with_process_limits(
                    config.process.timeout_seconds,
                    config.process.max_output_bytes,
                );

            let report = engine.scan(&dast_target, &gate).await?;

            match args.format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Sarif => {
                    println!("{}", serde_json::to_string_pretty(&report.sarif_log)?);
                }
                OutputFormat::Terminal => {
                    println!("🛡️  Aegix DAST Engine v{}", env!("CARGO_PKG_VERSION"));
                    println!("Target: {}", sanitize_terminal(&report.target, 500));
                    println!(
                        "Probed Endpoints / Checks: {} | Discovered Vulnerabilities: {}",
                        report.tested_endpoints_count,
                        report.findings.len()
                    );
                    println!("{:-<80}", "");

                    if report.findings.is_empty() {
                        println!("✅ No dynamic security vulnerabilities or misconfigurations discovered.");
                    } else {
                        for f in &report.findings {
                            let (badge, color) = match f.severity {
                                FindingSeverity::Critical | FindingSeverity::High => {
                                    ("🔴 ERROR", "High/Critical")
                                }
                                FindingSeverity::Medium => ("🟡 WARN ", "Medium"),
                                FindingSeverity::Low => ("🔵 NOTE ", "Low"),
                                FindingSeverity::Info => ("ℹ️  INFO ", "Info"),
                            };

                            println!(
                                "{} [{}] {}{}",
                                badge,
                                sanitize_terminal(&f.id, 200),
                                sanitize_terminal(report.target.trim_end_matches('/'), 400),
                                sanitize_terminal(&f.endpoint, 500)
                            );
                            println!("   └── Title: {}", sanitize_terminal(&f.title, 500));
                            println!("   └── Severity: {}", color);
                            println!("   └── Evidence: {}", sanitize_terminal(&f.evidence, 2000));
                            println!(
                                "   └── Remediation: {}",
                                sanitize_terminal(&f.remediation, 2000)
                            );
                            println!();
                        }
                    }
                    println!("{:-<80}", "");
                }
            }
        }
        Some(Commands::Api(args)) => {
            let api_config = ApiConfig {
                spec_path: args.spec_path.clone(),
                target: args.target.clone(),
                fuzz: args.fuzz,
                allow_destructive: args.allow_destructive,
                dry_run: args.dry_run,
                scope_path: args.scope.clone(),
                scope_key: args.scope_key.clone(),
                allow_localhost_unverified: args.allow_localhost_unverified,
                max_rps: args.max_rps,
                timeout_ms: args.timeout,
                headers: args.headers.clone(),
                insecure: args.insecure,
                schemathesis: args.schemathesis,
                baseline_path: args.baseline.clone(),
                format: format!("{:?}", args.format).to_lowercase(),
            };

            let engine = ApiEngine::new().with_process_limits(
                config.process.timeout_seconds,
                config.process.max_output_bytes,
            );
            let report = engine.scan(&api_config).await?;

            match args.format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Sarif => {
                    let sarif = engine.generate_sarif(&report);
                    println!("{}", serde_json::to_string_pretty(&sarif)?);
                }
                OutputFormat::Terminal => {
                    println!(
                        "🛡️  Aegix API Security Engine v{}",
                        env!("CARGO_PKG_VERSION")
                    );
                    println!(
                        "Specification: {}",
                        sanitize_terminal(&report.spec_path, 500)
                    );
                    println!(
                        "Dialect: {}",
                        sanitize_terminal(&report.spec_version.to_string(), 100)
                    );
                    println!(
                        "Audited Endpoints: {} | Findings Discovered: {}",
                        report.operations_count,
                        report.findings.len()
                    );
                    if report.fuzzed_endpoints > 0 {
                        println!(
                            "Fuzzed Endpoints: {} | Probes Sent: {} | Crash/Drift Findings: {}",
                            report.fuzzed_endpoints,
                            report.fuzzer_requests_sent,
                            report.fuzzer_errors_found
                        );
                    }
                    println!("{:-<80}", "");

                    if report.findings.is_empty() {
                        println!("✅ No API contract security vulnerabilities or anti-patterns detected.");
                    } else {
                        for f in &report.findings {
                            let (badge, color) = match f.severity {
                                SarifLevel::Error => ("🔴 ERROR", "High/Critical"),
                                SarifLevel::Warning => ("🟡 WARN ", "Medium"),
                                SarifLevel::Note => ("🔵 NOTE ", "Low"),
                                SarifLevel::None => ("ℹ️  INFO ", "Info"),
                            };
                            let rule = sanitize_terminal(&f.rule_id, 200);
                            let path = sanitize_terminal(&f.path, 500);
                            if let Some(ref m) = f.method {
                                println!(
                                    "{} [{}] {} {}",
                                    badge,
                                    rule,
                                    sanitize_terminal(m, 20),
                                    path
                                );
                            } else {
                                println!("{} [{}] {}", badge, rule, path);
                            }
                            println!("   └── Title: {}", sanitize_terminal(&f.title, 500));
                            println!("   └── Severity: {}", color);
                            println!("   └── Confidence: {:?}", f.confidence);
                            println!(
                                "   └── Location: {}",
                                sanitize_terminal(&f.json_pointer, 500)
                            );
                            println!(
                                "   └── Description: {}",
                                sanitize_terminal(&f.description, 2000)
                            );
                            println!(
                                "   └── Remediation: {}",
                                sanitize_terminal(&f.remediation, 2000)
                            );
                            println!();
                        }
                    }
                    println!("{:-<80}", "");
                }
            }
        }
        Some(Commands::Cloud(args)) => {
            let engine = CloudEngine::default();
            let config = aegix_cloud::parser::CloudParser::parse_path(&args.target)?;
            let report = engine.scan(&config).await?;

            // Handle save baseline if requested
            if let Some(ref save_path) = args.save_baseline {
                let baseline = engine.generate_baseline(&report, &args.target);
                baseline.save_to_path(save_path)?;
                println!(
                    "Saved {} findings to baseline snapshot '{}'",
                    report.findings.len(),
                    save_path.display()
                );
            }

            // Load baseline for suppression if requested
            let baseline_opt = if let Some(ref base_path) = args.baseline {
                Some(aegix_core::baseline::AegixBaseline::load_from_path(
                    base_path,
                )?)
            } else {
                None
            };

            let output_str = match args.format {
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Sarif => {
                    let sarif = engine.to_sarif(&report, &args.target, baseline_opt.as_ref());
                    serde_json::to_string_pretty(&sarif)?
                }
                OutputFormat::Terminal => {
                    if let Some(ref base) = baseline_opt {
                        let filtered_report = CloudEngine::filter_baseline(&report, base);
                        engine.format_terminal(&filtered_report)
                    } else {
                        engine.format_terminal(&report)
                    }
                }
            };

            if let Some(ref out_path) = args.output {
                write_text_output(out_path, &output_str)?;
                println!("Audit report written to {}", out_path.display());
            } else {
                print!("{}", output_str);
            }
        }
        Some(Commands::Iac(args)) => {
            let engine = IacEngine::new();
            let report = if args.target.to_string_lossy() == "-" {
                let mut stdin = std::io::stdin();
                engine
                    .scan_reader(&mut stdin, &PathBuf::from("stdin.yaml"))
                    .await?
            } else {
                engine.scan_file(&args.target).await?
            };

            // Handle save baseline if requested
            if let Some(ref save_path) = args.save_baseline {
                let baseline = engine.generate_baseline(&report, &args.target);
                baseline.save_to_path(save_path)?;
                println!(
                    "Saved {} findings to baseline snapshot '{}'",
                    report.findings.len(),
                    save_path.display()
                );
            }

            // Load baseline for suppression if requested
            let baseline_opt = if let Some(ref base_path) = args.baseline {
                Some(aegix_core::baseline::AegixBaseline::load_from_path(
                    base_path,
                )?)
            } else {
                None
            };

            let output_str = match args.format {
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Sarif => {
                    let sarif = engine.to_sarif(&report, &args.target, baseline_opt.as_ref());
                    serde_json::to_string_pretty(&sarif)?
                }
                OutputFormat::Terminal => {
                    if let Some(ref base) = baseline_opt {
                        let filtered_report = IacEngine::filter_baseline(&report, base);
                        engine.format_terminal(&filtered_report)
                    } else {
                        engine.format_terminal(&report)
                    }
                }
            };

            if let Some(ref out_path) = args.output {
                write_text_output(out_path, &output_str)?;
                println!("Audit report written to {}", out_path.display());
            } else {
                print!("{}", output_str);
            }
        }
        Some(Commands::Pipeline(args)) => {
            let mut engine = PipelineEngine::new();

            for tb in &args.trusted_builder {
                engine = engine.with_trusted_builder(tb);
            }
            if let Some(ref keyring_path) = args.trusted_keyring {
                engine = engine.with_trusted_keyring_file(keyring_path)?;
            }
            if let Some(ref repo) = args.expected_repo {
                engine = engine.with_expected_source_repo(repo);
            }

            // Load baseline for suppression if requested
            let baseline_opt = if let Some(ref base_path) = args.baseline {
                let base = aegix_core::baseline::AegixBaseline::load_from_path(base_path)?;
                engine = engine.with_baseline(base.clone());
                Some(base)
            } else {
                None
            };

            let report = if args.target.to_string_lossy() == "-" {
                let mut stdin = std::io::stdin();
                engine
                    .scan_reader(&mut stdin, &PathBuf::from("stdin.yaml"))
                    .await?
            } else if args.target.is_dir() {
                engine.scan_directory(&args.target).await?
            } else {
                engine
                    .scan_file(&args.target, args.artifact.as_deref())
                    .await?
            };

            // Handle save baseline if requested
            if let Some(ref save_path) = args.save_baseline {
                let baseline = engine.generate_baseline(&report, &args.target);
                baseline.save_to_path(save_path)?;
                println!(
                    "Saved {} findings to baseline snapshot '{}'",
                    report.findings.len(),
                    save_path.display()
                );
            }

            let output_str = match args.format {
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Sarif => {
                    let sarif = engine.to_sarif(&report)?;
                    serde_json::to_string_pretty(&sarif)?
                }
                OutputFormat::Terminal => {
                    if let Some(ref base) = baseline_opt {
                        let filtered_report = PipelineEngine::filter_baseline(&report, base);
                        format_pipeline_terminal(&filtered_report)
                    } else {
                        format_pipeline_terminal(&report)
                    }
                }
            };

            if let Some(ref out_path) = args.output {
                write_text_output(out_path, &output_str)?;
                println!("Audit report written to {}", out_path.display());
            } else {
                print!("{}", output_str);
            }

            if !report.findings.is_empty() {
                std::process::exit(1);
            }
        }
        Some(Commands::Mobile(args)) => {
            use aegix_mobile::traits::MobileScanner;
            use aegix_mobile::MobileEngine;

            let baseline_opt = if let Some(ref base_path) = args.baseline {
                if base_path.exists() {
                    let content = read_text_input(base_path, MAX_TEXT_INPUT_BYTES)?;
                    let base: aegix_core::baseline::AegixBaseline = serde_json::from_str(&content)?;
                    Some(base)
                } else {
                    anyhow::bail!("Baseline file not found at: {}", base_path.display());
                }
            } else {
                None
            };

            let mut engine = MobileEngine::new(args.release);
            if let Some(ref base) = baseline_opt {
                engine = engine.with_baseline(base.clone());
            }

            let report = if args.target == Path::new("-") {
                let buffer = read_text_input(Path::new("-"), MAX_TEXT_INPUT_BYTES)?;
                let mut cursor = std::io::Cursor::new(buffer.into_bytes());
                engine
                    .scan_reader(&mut cursor, Path::new("stdin-mobile.xml"))
                    .await?
            } else if args.target.is_file() {
                engine.scan_file(&args.target).await?
            } else if args.target.is_dir() {
                engine.scan_directory(&args.target).await?
            } else {
                anyhow::bail!("Target path not found: {}", args.target.display());
            };

            if let Some(ref save_path) = args.save_baseline {
                let new_baseline = engine.generate_baseline(&report, &args.target);
                let json_data = serde_json::to_string_pretty(&new_baseline)?;
                write_text_output(save_path, &json_data)?;
                println!(
                    "Saved {} findings to baseline snapshot '{}'",
                    report.findings.len(),
                    save_path.display()
                );
            }

            let output_str = match args.format {
                OutputFormat::Json => serde_json::to_string_pretty(&report)?,
                OutputFormat::Sarif => {
                    let sarif = engine.to_sarif(&report)?;
                    serde_json::to_string_pretty(&sarif)?
                }
                OutputFormat::Terminal => {
                    if let Some(ref base) = baseline_opt {
                        let filtered_report = MobileEngine::filter_baseline(&report, base);
                        format_mobile_terminal(&filtered_report)
                    } else {
                        format_mobile_terminal(&report)
                    }
                }
            };

            if let Some(ref out_path) = args.output {
                write_text_output(out_path, &output_str)?;
                println!("Audit report written to {}", out_path.display());
            } else {
                print!("{}", output_str);
            }

            if !report.findings.is_empty() {
                std::process::exit(1);
            }
        }
        Some(Commands::Threat(args)) => {
            use aegix_threat::models::MitreMatrixDomain;
            use aegix_threat::report::ThreatReportFormatter;
            use aegix_threat::traits::ThreatScanner;
            use aegix_threat::ThreatEngine;

            let baseline_opt = if let Some(ref base_path) = args.baseline {
                if base_path.exists() {
                    let content = read_text_input(base_path, MAX_TEXT_INPUT_BYTES)?;
                    let base: aegix_core::baseline::AegixBaseline = serde_json::from_str(&content)?;
                    Some(base)
                } else {
                    anyhow::bail!("Baseline file not found at: {}", base_path.display());
                }
            } else {
                None
            };

            let domain = MitreMatrixDomain::from_str_loose(&args.domain)
                .unwrap_or(MitreMatrixDomain::EnterpriseAttack);

            let mut engine = ThreatEngine::new()
                .with_domain(domain)
                .with_layer_name(args.layer_name);

            if let Some(base) = baseline_opt {
                engine = engine.with_baseline(base);
            }

            let report = if args.input == Path::new("-") {
                let buffer = read_text_input(Path::new("-"), MAX_TEXT_INPUT_BYTES)?;
                engine.scan_sarif(&buffer).await?
            } else if args.input.is_file() {
                // Read through the bounded helper instead of letting the
                // engine open the file itself, so a huge or device-backed
                // SARIF input cannot exhaust memory.
                let buffer = read_text_input(&args.input, MAX_TEXT_INPUT_BYTES)?;
                engine.scan_sarif(&buffer).await?
            } else {
                anyhow::bail!("Input SARIF file not found: {}", args.input.display());
            };

            let output_str = match args.format {
                ThreatOutputFormat::Json => ThreatReportFormatter::to_json(&report)?,
                ThreatOutputFormat::Navigator => ThreatReportFormatter::to_navigator_json(&report)?,
                ThreatOutputFormat::Sarif => {
                    let sarif = engine.export_sarif_report(&report)?;
                    serde_json::to_string_pretty(&sarif)?
                }
                ThreatOutputFormat::Terminal => {
                    ThreatReportFormatter::render_terminal(&report, engine.catalog())
                }
            };

            if let Some(ref out_path) = args.output {
                write_text_output(out_path, &output_str)?;
                println!("Threat model report written to {}", out_path.display());
            } else {
                print!("{}", output_str);
            }

            if report.total_findings > 0 {
                std::process::exit(1);
            }
        }
        Some(Commands::Trace(args)) => {
            use aegix_graph::{
                AttackGraph, ChokePointAnalyzer, GraphCorrelator, GraphExporter, JsonExporter,
                MermaidExporter, PathFinder, SarifExporter, StandardChokePointAnalyzer,
                StandardGraphCorrelator, StandardPathFinder, StandardTelemetryIngester,
                TelemetryIngester, TerminalExporter,
            };

            let mut graph = AttackGraph::new();
            let ingester = StandardTelemetryIngester::new();

            // 1. Ingest input telemetry from file, STDIN, or automated directory scan
            let sarif_opt: Option<SarifLog> = if let Some(ref input_path) = args.input {
                if input_path != Path::new("-") && !input_path.is_file() {
                    anyhow::bail!("Input SARIF file not found: {}", input_path.display());
                }
                let content = read_text_input(input_path, MAX_TEXT_INPUT_BYTES)?;
                Some(serde_json::from_str(&content)?)
            } else if args.path.is_file()
                && (args
                    .path
                    .extension()
                    .is_some_and(|ext| ext == "json" || ext == "sarif"))
            {
                let content = read_text_input(&args.path, MAX_TEXT_INPUT_BYTES)?;
                Some(serde_json::from_str(&content)?)
            } else {
                None
            };

            if let Some(ref sarif) = sarif_opt {
                ingester.ingest_sarif(&mut graph, sarif)?;
            } else {
                let mut sarif_log = SarifLog::new("aegix-trace", env!("CARGO_PKG_VERSION"));

                let sast_engine = NativeRuleEngine::default();
                let ctx = ScanContext::new(&args.path);
                if let Ok(findings) = sast_engine.analyze(&ctx).await {
                    for f in findings {
                        sarif_log.add_result(f);
                    }
                }

                let secret_engine = SecretEngine::default();
                if let Ok(raw_secrets) = secret_engine.scan_path(&args.path).await {
                    for s in secret_engine.to_sarif(&raw_secrets) {
                        sarif_log.add_result(s);
                    }
                }

                ingester.ingest_sarif(&mut graph, &sarif_log)?;
            }

            // 2. Correlate findings via 5-tier correlation engine
            let correlator = StandardGraphCorrelator::new();
            correlator.correlate(&mut graph)?;

            // 3. Cycle-safe bounded DFS path discovery
            let path_finder = StandardPathFinder::new();
            let mut paths = path_finder.find_paths(&graph, args.max_depth, 100, args.min_risk)?;

            // 4. Baseline filtering if provided
            if let Some(ref base_path) = args.baseline {
                if base_path.exists() {
                    let baseline = AegixBaseline::load_from_path(base_path)?;
                    paths.retain(|p| !baseline.contains(&format!("path:{}", p.id)));
                }
            }

            if let Some(ref save_path) = args.save_baseline {
                let mut base = AegixBaseline::new();
                for p in &paths {
                    let fp = format!("path:{}", p.id);
                    base.fingerprints.insert(fp.clone());
                    base.findings
                        .push(aegix_core::baseline::BaselineFindingEntry {
                            rule_id: "PATH-EXPLOIT-CHAIN".to_string(),
                            fingerprint: fp,
                            location: Some(format!("hops:{}", p.hop_count)),
                            message: Some(format!("Attack path risk {:.1}", p.path_risk)),
                        });
                }
                base.total_findings = base.fingerprints.len();
                base.save_to_path(save_path)?;
            }

            // 5. Choke-point cut-vertex ranking
            let analyzer = StandardChokePointAnalyzer::new();
            let choke_points = analyzer.analyze_choke_points(&graph, &paths)?;

            // 6. Export representation
            let output_str = match args.format {
                TraceFormat::Terminal => {
                    let exporter = TerminalExporter::new(args.output.is_none());
                    exporter.export(&graph, &paths, &choke_points)?
                }
                TraceFormat::Mermaid => {
                    let exporter = MermaidExporter::new();
                    exporter.export(&graph, &paths, &choke_points)?
                }
                TraceFormat::Json => {
                    let exporter = JsonExporter::new();
                    exporter.export(&graph, &paths, &choke_points)?
                }
                TraceFormat::Sarif => {
                    let exporter = SarifExporter::new();
                    exporter.export(&graph, &paths, &choke_points)?
                }
            };

            if let Some(ref out_path) = args.output {
                write_text_output(out_path, &output_str)?;
                println!("Attack path report written to {}", out_path.display());
            } else {
                print!("{}", output_str);
            }

            // 7. Check fail_on threshold for exit code
            let max_risk = paths
                .iter()
                .map(|p| p.path_risk)
                .max_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal))
                .unwrap_or(0.0);

            if max_risk >= args.fail_on {
                std::process::exit(1);
            }
        }
        Some(Commands::Risk(args)) => {
            use aegix_core::baseline::BaselineFindingEntry;
            use aegix_risk::{
                JsonExporter as RiskJsonExporter, RiskEngine, RiskExporter, RiskPrioritizer,
                RiskScanOptions, RiskTier, SarifExporter as RiskSarifExporter,
                TerminalExporter as RiskTerminalExporter,
            };
            let options = RiskScanOptions {
                min_score: if args.min_score.is_finite() {
                    args.min_score
                } else {
                    0.0
                },
                show_suppressed: args.show_suppressed,
                use_cargo_metadata: !args.no_cargo_metadata,
                external_epss_db: args.epss_db.clone(),
            };

            let sarif_opt: Option<SarifLog> = if let Some(ref input_path) = args.input {
                let content = if input_path != Path::new("-") && !input_path.is_file() {
                    eprintln!("Input SARIF file not found: {}", input_path.display());
                    std::process::exit(2);
                } else {
                    match read_text_input(input_path, MAX_TEXT_INPUT_BYTES) {
                        Ok(content) => content,
                        Err(error) => {
                            eprintln!(
                                "Error reading SARIF telemetry '{}': {}",
                                input_path.display(),
                                error
                            );
                            std::process::exit(2);
                        }
                    }
                };

                match serde_json::from_str(&content) {
                    Ok(log) => Some(log),
                    Err(e) => {
                        eprintln!("Malformed SARIF telemetry: {}", e);
                        std::process::exit(2);
                    }
                }
            } else if args.path.is_file()
                && args
                    .path
                    .extension()
                    .is_some_and(|ext| ext == "json" || ext == "sarif")
            {
                let content = match read_text_input(&args.path, MAX_TEXT_INPUT_BYTES) {
                    Ok(content) => content,
                    Err(e) => {
                        eprintln!("Error reading SARIF file '{}': {}", args.path.display(), e);
                        std::process::exit(2);
                    }
                };
                match serde_json::from_str(&content) {
                    Ok(log) => Some(log),
                    Err(e) => {
                        eprintln!("Malformed SARIF telemetry: {}", e);
                        std::process::exit(2);
                    }
                }
            } else {
                None
            };

            let engine = RiskEngine::new();
            let report_res = if let Some(ref sarif) = sarif_opt {
                let target_root = if args.path.is_file() {
                    args.path.parent().unwrap_or(Path::new("."))
                } else {
                    args.path.as_path()
                };
                engine.prioritize_sarif(target_root, sarif, &options).await
            } else {
                engine.prioritize_path(&args.path, &options).await
            };

            let mut report = match report_res {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Tri-Factor risk analysis error: {}", e);
                    std::process::exit(2);
                }
            };

            if let Some(ref base_path) = args.baseline {
                if base_path.exists() {
                    match AegixBaseline::load_from_path(base_path) {
                        Ok(baseline) => {
                            report.findings.retain(|f| !baseline.contains(&f.id));
                            report.recompute_counts();
                        }
                        Err(e) => {
                            eprintln!("Error reading baseline '{}': {}", base_path.display(), e);
                            std::process::exit(2);
                        }
                    }
                }
            }

            if let Some(ref save_path) = args.save_baseline {
                let mut base = AegixBaseline::new();
                for f in &report.findings {
                    base.fingerprints.insert(f.id.clone());
                    base.findings.push(BaselineFindingEntry {
                        rule_id: f.rule_id.clone(),
                        fingerprint: f.id.clone(),
                        location: f.file_path.clone(),
                        message: Some(f.summary.clone()),
                    });
                }
                base.total_findings = base.fingerprints.len();
                if let Err(e) = base.save_to_path(save_path) {
                    eprintln!("Error writing baseline '{}': {}", save_path.display(), e);
                    std::process::exit(2);
                }
            }

            let output_res = match args.format {
                OutputFormat::Terminal => {
                    RiskTerminalExporter::new(args.output.is_none()).export(&report)
                }
                OutputFormat::Json => RiskJsonExporter::new().export(&report),
                OutputFormat::Sarif => RiskSarifExporter::new().export(&report),
            };

            let output_str = match output_res {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Risk report formatting error: {}", e);
                    std::process::exit(2);
                }
            };

            if let Some(ref out_path) = args.output {
                if let Err(e) = write_text_output(out_path, &output_str) {
                    eprintln!("Error writing output file '{}': {}", out_path.display(), e);
                    std::process::exit(2);
                }
                println!("Tri-Factor risk report written to {}", out_path.display());
            } else {
                print!("{}", output_str);
            }

            let fail_on_bps = if args.fail_on.is_finite() && args.fail_on >= 0.0 {
                (args.fail_on * 100.0).round() as u32
            } else {
                u32::MAX
            };

            let breach = report
                .findings
                .iter()
                .filter(|f| f.breakdown.tier != RiskTier::Suppressed)
                .any(|f| f.breakdown.score_bps >= fail_on_bps);

            if breach {
                std::process::exit(1);
            }
        }
        Some(Commands::Fix(args)) => {
            let language_override =
                args.lang
                    .as_deref()
                    .and_then(|l| match l.to_ascii_lowercase().as_str() {
                        "python" | "py" => Some(SourceLanguage::Python),
                        "javascript" | "js" => Some(SourceLanguage::JavaScript),
                        "typescript" | "ts" => Some(SourceLanguage::TypeScript),
                        "go" | "golang" => Some(SourceLanguage::Go),
                        "rust" | "rs" => Some(SourceLanguage::Rust),
                        _ => None,
                    });

            let dry_run = args.dry_run || !args.auto;
            let options = FixScanOptions {
                sarif_path: args.sarif.clone(),
                rules_filter: args.rules,
                language_override,
                generate_tests: args.write_tests,
                max_file_size: 10 * 1024 * 1024,
            };

            let engine = FixEngine::new();
            let plan = if let Some(ref sarif_path) = args.sarif {
                let sarif_content = match read_text_input(sarif_path, MAX_TEXT_INPUT_BYTES) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Error reading SARIF file '{}': {}", sarif_path.display(), e);
                        std::process::exit(2);
                    }
                };
                let sarif_log: SarifLog = match serde_json::from_str(&sarif_content) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Error parsing SARIF JSON: {}", e);
                        std::process::exit(2);
                    }
                };
                match engine.plan_sarif(&args.path, &sarif_log, &options).await {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Remediation planning failed: {}", e);
                        std::process::exit(2);
                    }
                }
            } else {
                match engine.plan_path(&args.path, &options).await {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Remediation planning failed: {}", e);
                        std::process::exit(2);
                    }
                }
            };

            println!("🛠️  Aegix AST & Autonomous Remediation Engine");
            println!("Target: {}", plan.target_path.display());
            println!(
                "Vulnerabilities Detected: {}",
                plan.total_vulnerabilities_detected
            );
            println!("Surgical Patches Synthesized: {}", plan.patches.len());
            println!("Unfixable Findings: {}", plan.unfixable_count);

            if let Some(ref diff_path) = args.output_diff {
                let mut full_diff = String::new();
                for d in &plan.diffs {
                    full_diff.push_str(&d.raw_diff);
                    full_diff.push('\n');
                }
                if let Err(e) = write_text_output(diff_path, &full_diff) {
                    eprintln!("Error saving diff file '{}': {}", diff_path.display(), e);
                    std::process::exit(2);
                }
                println!("💾 Unified diff saved to {}", diff_path.display());
            }

            if dry_run {
                if !plan.diffs.is_empty() {
                    println!("\n📋 Planned Unified Diffs (Dry-Run Preview):");
                    for diff in &plan.diffs {
                        println!("{}", diff.raw_diff);
                    }
                }
                if !args.auto {
                    println!("\n💡 Run with '--auto' to atomically apply these patches to disk.");
                }
            } else {
                match engine.apply_plan(&plan).await {
                    Ok(res) => {
                        println!(
                            "\n✨ Applied {} patch(es) across {} file(s) in {}ms.",
                            res.applied_patches,
                            res.modified_files.len(),
                            res.duration_ms
                        );
                        for f in &res.modified_files {
                            println!("   - Modified: {}", f.display());
                        }
                        if !res.written_test_files.is_empty() {
                            println!(
                                "🧪 Generated {} autonomous eradication unit test file(s):",
                                res.written_test_files.len()
                            );
                            for t in &res.written_test_files {
                                println!("   - Test: {}", t.display());
                            }
                        }
                        for failure in &res.failed_patches {
                            eprintln!("⚠️  {failure}");
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to apply remediation patches: {}", e);
                        std::process::exit(2);
                    }
                }
            }

            if plan.unfixable_count > 0 {
                std::process::exit(1);
            }
        }
        Some(Commands::Report(args)) => {
            let (sarif_log, target_str) = if let Some(ref sarif_path) = args.sarif {
                let content = match read_text_input(sarif_path, MAX_TEXT_INPUT_BYTES) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Error reading SARIF file '{}': {}", sarif_path.display(), e);
                        std::process::exit(2);
                    }
                };
                let log: SarifLog = match serde_json::from_str(&content) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Error parsing SARIF JSON: {}", e);
                        std::process::exit(2);
                    }
                };
                (log, sarif_path.to_string_lossy().to_string())
            } else if args.path.is_file()
                && args
                    .path
                    .extension()
                    .is_some_and(|ext| ext == "json" || ext == "sarif")
            {
                let content = match read_text_input(&args.path, MAX_TEXT_INPUT_BYTES) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Error reading file '{}': {}", args.path.display(), e);
                        std::process::exit(2);
                    }
                };
                let log: SarifLog = match serde_json::from_str(&content) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("Error parsing SARIF JSON: {}", e);
                        std::process::exit(2);
                    }
                };
                (log, args.path.to_string_lossy().to_string())
            } else {
                // In-process multi-engine scan
                let sast_engine = NativeRuleEngine::default();
                let ctx = ScanContext::new(&args.path);
                let sast_findings = sast_engine.analyze(&ctx).await.unwrap_or_default();

                let secret_engine = SecretEngine::default();
                let raw_secrets = secret_engine
                    .scan_path(&args.path)
                    .await
                    .unwrap_or_default();
                let secret_findings = secret_engine.to_sarif(&raw_secrets);

                let mut log = SarifLog::new("Aegix Engine", env!("CARGO_PKG_VERSION"));
                for rule in sast_engine.rules() {
                    log.add_rule(ReportingDescriptor {
                        id: rule.id.clone(),
                        name: Some(rule.name.clone()),
                        short_description: Message {
                            text: rule.message.clone(),
                        },
                        full_description: None,
                        help_uri: Some(rule.help_uri.clone()),
                    });
                }
                for f in sast_findings.into_iter().chain(secret_findings) {
                    log.add_result(f);
                }
                (log, args.path.to_string_lossy().to_string())
            };

            let aggregator = DefaultMetricsAggregator::new();
            let report = match aggregator.aggregate_sarif(&sarif_log, &target_str) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Executive report aggregation failed: {}", e);
                    std::process::exit(2);
                }
            };

            if let Some(ref html_path) = args.html {
                let generator = DefaultHtmlReportGenerator::new();
                match generator.generate_html(&report) {
                    Ok(html) => {
                        if let Err(e) = write_text_output(html_path, &html) {
                            eprintln!(
                                "Error saving HTML report to '{}': {}",
                                html_path.display(),
                                e
                            );
                            std::process::exit(2);
                        }
                        println!("📄 Executive HTML report saved to {}", html_path.display());
                    }
                    Err(e) => {
                        eprintln!("HTML report generation failed: {}", e);
                        std::process::exit(2);
                    }
                }
            }

            if let Some(ref json_path) = args.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(json_str) => {
                        if let Err(e) = write_text_output(json_path, &json_str) {
                            eprintln!(
                                "Error saving JSON report to '{}': {}",
                                json_path.display(),
                                e
                            );
                            std::process::exit(2);
                        }
                        println!("📊 Executive JSON report saved to {}", json_path.display());
                    }
                    Err(e) => {
                        eprintln!("JSON serialization failed: {}", e);
                        std::process::exit(2);
                    }
                }
            }

            if !args.no_terminal {
                let dashboard = DefaultTerminalDashboard::new(true);
                match dashboard.render_dashboard(&report) {
                    Ok(rendered) => print!("{}", rendered),
                    Err(e) => {
                        eprintln!("Terminal dashboard rendering failed: {}", e);
                        std::process::exit(2);
                    }
                }
            }
        }
        Some(Commands::Mcp(args)) => {
            let workspace = match args.workspace {
                Some(ref path) => path.clone(),
                None => {
                    // `general.workspace_dir` defaults to "."; resolve any
                    // configured path relative to the invocation directory.
                    let cwd = std::env::current_dir()?;
                    if config.general.workspace_dir == Path::new(".") {
                        cwd
                    } else {
                        cwd.join(&config.general.workspace_dir)
                    }
                }
            };
            let facade = aegix_mcp::AegixEngineFacade::with_workspace(&workspace)?
                .with_read_only(!args.allow_write);
            let router = aegix_mcp::McpRouter::with_facade(facade);
            aegix_mcp::server::run_server(aegix_mcp::StdioTransport::stdio(), router).await?;
        }
        Some(Commands::Dist(args)) => {
            use aegix_dist::*;

            match args.action {
                DistSubcommand::Build {
                    binary,
                    triple,
                    output,
                    include,
                } => {
                    let target_triple = if let Some(ref t) = triple {
                        TargetTriple::from_triple_str(t)
                            .ok_or_else(|| anyhow::anyhow!("Unsupported target triple '{}'", t))?
                    } else {
                        TargetTriple::current().map_err(|e| {
                            anyhow::anyhow!("Could not detect host target triple: {}", e)
                        })?
                    };

                    let packager = DeterministicTarGzPackager::new(target_triple);
                    let out_path = output.unwrap_or_else(|| {
                        PathBuf::from(format!(
                            "aegix-v{}-{}.tar.gz",
                            env!("CARGO_PKG_VERSION"),
                            target_triple
                        ))
                    });

                    let binary_name = binary
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| anyhow::anyhow!("Invalid binary file name"))?;
                    let mut additional_files: Vec<(String, Vec<u8>)> = Vec::new();
                    for path in &include {
                        let name =
                            path.file_name()
                                .and_then(|name| name.to_str())
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "Invalid include file name '{}'",
                                        path.display()
                                    )
                                })?;
                        if name == binary_name {
                            anyhow::bail!(
                                "Include file '{}' collides with the binary name",
                                path.display()
                            );
                        }
                        if additional_files.iter().any(|(entry, _)| entry == name) {
                            anyhow::bail!("Duplicate include file name '{}'", name);
                        }
                        let content = aegix_core::read_bytes_bounded(path, 4 * 1024 * 1024)
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "Failed to read include file '{}': {}",
                                    path.display(),
                                    e
                                )
                            })?;
                        additional_files.push((name.to_string(), content));
                    }
                    let additional_refs: Vec<(&str, &[u8])> = additional_files
                        .iter()
                        .map(|(name, content)| (name.as_str(), content.as_slice()))
                        .collect();

                    println!("📦 Packaging release archive: {}", out_path.display());
                    let asset = packager
                        .package_tar_gz(&binary, &additional_refs, &out_path)
                        .map_err(|e| anyhow::anyhow!("Packaging failed: {}", e))?;

                    println!("✅ Created archive: {}", asset.file_name);
                    println!("   SHA-256: {}", asset.sha256);
                    println!("   Size:    {} bytes", asset.size_bytes);
                }
                DistSubcommand::Manifest {
                    dir,
                    version,
                    output,
                } => {
                    let ver = version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
                    let out_path = output.unwrap_or_else(|| dir.join("release-manifest.json"));

                    let engine = DefaultManifestEngine;
                    let mut assets = Vec::new();

                    if let Ok(entries) = std::fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if p.is_file() {
                                let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                                if fname.ends_with(".tar.gz") {
                                    for t in [
                                        TargetTriple::X86_64UnknownLinuxMusl,
                                        TargetTriple::Aarch64UnknownLinuxMusl,
                                        TargetTriple::X86_64UnknownLinuxGnu,
                                        TargetTriple::Aarch64UnknownLinuxGnu,
                                        TargetTriple::X86_64AppleDarwin,
                                        TargetTriple::Aarch64AppleDarwin,
                                        TargetTriple::X86_64PcWindowsMsvc,
                                    ] {
                                        if fname.contains(t.as_str()) {
                                            if let (Ok(sha256), Ok(sha512), Ok(meta)) = (
                                                DefaultManifestEngine::compute_sha256(&p),
                                                DefaultManifestEngine::compute_sha512(&p),
                                                p.metadata(),
                                            ) {
                                                assets.push(ReleaseAsset {
                                                    file_name: fname.to_string(),
                                                    target_triple: t,
                                                    sha256,
                                                    sha512,
                                                    size_bytes: meta.len(),
                                                });
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let git_commit =
                        std::env::var("GIT_COMMIT").unwrap_or_else(|_| "unknown".into());
                    let manifest = engine.create_manifest(&ver, &git_commit, &ver, assets);
                    engine
                        .write_manifest(&manifest, &out_path)
                        .map_err(|e| anyhow::anyhow!("Failed to write manifest: {}", e))?;

                    println!("📄 Generated release manifest: {}", out_path.display());
                    println!("   Platform Version: v{}", manifest.platform_version);
                    println!("   Assets Cataloged: {}", manifest.assets.len());
                }
                DistSubcommand::Verify { manifest, dir } => {
                    let manifest_content = read_text_input(&manifest, MAX_TEXT_INPUT_BYTES)
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "Failed to read manifest '{}': {}",
                                manifest.display(),
                                e
                            )
                        })?;
                    let rel_manifest: ReleaseManifest = serde_json::from_str(&manifest_content)
                        .map_err(|e| {
                            anyhow::anyhow!("Failed to parse release-manifest.json: {}", e)
                        })?;

                    let engine = DefaultManifestEngine;
                    println!(
                        "🔍 Verifying {} release assets against manifest...",
                        rel_manifest.assets.len()
                    );
                    match engine.verify_manifest_assets(&rel_manifest, &dir) {
                        Ok(verified) => {
                            println!(
                                "✅ Successfully verified {} assets with valid SHA-256 digests.",
                                verified.len()
                            );
                            for a in verified {
                                println!("   - {}", a);
                            }
                        }
                        Err(e) => {
                            eprintln!("❌ Verification failure: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                DistSubcommand::Package {
                    format,
                    version,
                    sha256,
                    url,
                    output,
                } => {
                    let ver = version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
                    let hash = sha256.unwrap_or_else(|| {
                        "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string()
                    });
                    let triple =
                        TargetTriple::current().unwrap_or(TargetTriple::X86_64UnknownLinuxMusl);
                    let meta = PackageMetadata {
                        name: "aegix".to_string(),
                        version: ver.clone(),
                        description:
                            "Autonomous Vulnerability Intelligence & Remediation Platform"
                                .to_string(),
                        homepage: "https://github.com/yusufjohn-shaik/AEGIX".to_string(),
                        license: "Apache-2.0".to_string(),
                        maintainer: "Shaik Yusuf John <yusufjohn252007@gmail.com>".to_string(),
                        target_triple: triple,
                        archive_sha256: hash,
                        archive_url: url.unwrap_or_else(|| {
                            format!(
                                "https://github.com/yusufjohn-shaik/AEGIX/releases/download/v{}/aegix-v{}-{}.tar.gz",
                                ver, ver, triple
                            )
                        }),
                    };

                    let gen = DefaultPackageGenerator;
                    let rendered = match format.as_str() {
                        "homebrew" => gen.generate_homebrew(&meta),
                        "debian" => gen.generate_debian_control(&meta),
                        "rpm" => gen.generate_rpm_spec(&meta),
                        "dockerfile" => gen.generate_hardened_dockerfile("aegix"),
                        other => anyhow::bail!("Unsupported package format '{}'", other),
                    };

                    if let Some(ref out_file) = output {
                        write_text_output(out_file, &rendered)?;
                        println!("Package definition saved to {}", out_file.display());
                    } else {
                        print!("{}", rendered);
                    }
                }
            }
        }
        Some(Commands::Update(args)) => {
            use aegix_dist::*;

            let current_exe = std::env::current_exe()?;
            let current_version = env!("CARGO_PKG_VERSION");
            let target_triple = TargetTriple::current()
                .map_err(|e| anyhow::anyhow!("Could not detect host architecture: {}", e))?;

            if !args.force {
                if let Err(e) = AtomicUpdateEngine::check_managed_environment(&current_exe) {
                    eprintln!("⚠️  {}", e);
                    std::process::exit(1);
                }
            }

            if args.check {
                println!("Aegix Current Version: v{}", current_version);
                println!("Host Architecture:     {}", target_triple);
                println!("Binary Path:           {}", current_exe.display());
                if let Some(ref m_path) = args.manifest {
                    let content = read_text_input(m_path, MAX_TEXT_INPUT_BYTES)?;
                    let manifest: ReleaseManifest = serde_json::from_str(&content)?;
                    println!("Manifest Version:      v{}", manifest.platform_version);
                    if manifest.platform_version != current_version {
                        println!(
                            "💡 An update to v{} is available in {}",
                            manifest.platform_version,
                            m_path.display()
                        );
                    } else {
                        println!("✅ You are on the latest release.");
                    }
                }
                return Ok(());
            }

            let manifest_path = args
                .manifest
                .unwrap_or_else(|| PathBuf::from("release-manifest.json"));
            let staged_binary = match args.binary {
                Some(b) => b,
                None => {
                    eprintln!(
                        "Error: Staged binary path is required for air-gapped self-update (use --binary <PATH>)"
                    );
                    std::process::exit(1);
                }
            };

            let manifest_content =
                read_text_input(&manifest_path, MAX_TEXT_INPUT_BYTES).map_err(|e| {
                    anyhow::anyhow!(
                        "Failed to read manifest file '{}': {}",
                        manifest_path.display(),
                        e
                    )
                })?;
            let manifest: ReleaseManifest = serde_json::from_str(&manifest_content)
                .map_err(|e| anyhow::anyhow!("Failed to parse release-manifest.json: {}", e))?;

            let engine = AtomicUpdateEngine;
            let plan = engine
                .plan_update(current_version, &manifest, target_triple, &staged_binary)
                .map_err(|e| anyhow::anyhow!("Update planning failed: {}", e))?;

            println!(
                "🔄 Executing atomic self-update: v{} -> v{}",
                plan.current_version, plan.target_version
            );
            let result = engine
                .apply_atomic_update(&plan)
                .map_err(|e| anyhow::anyhow!("Update execution failed: {}", e))?;

            println!("✨ {}", result.message);
        }
        None => {
            println!(
                "🛡️  Aegix {} - Next-Generation Autonomous Vulnerability Intelligence",
                env!("CARGO_PKG_VERSION")
            );
            println!("Run 'aegix --help' for available commands.");
        }
    }

    Ok(())
}

fn format_pipeline_terminal(report: &aegix_pipeline::PipelineReport) -> String {
    let mut out = String::new();
    out.push_str("\n🛡️  Aegix CI/CD Pipeline & SLSA Provenance Security Audit Report\n");
    out.push_str("======================================================================\n");
    out.push_str(&format!(
        "Target:            {}\n",
        sanitize_terminal(&report.target_path, 500)
    ));
    out.push_str(&format!(
        "Documents Scanned: {}\n",
        report.total_documents_scanned
    ));
    out.push_str(&format!(
        "Jobs Evaluated:    {}\n",
        report.total_jobs_evaluated
    ));
    out.push_str(&format!(
        "Steps Evaluated:   {}\n",
        report.total_steps_evaluated
    ));
    out.push_str(&format!(
        "Suppressed:        {}\n",
        report.suppressed_findings_count
    ));
    out.push_str(&format!("Active Findings:   {}\n", report.findings.len()));
    out.push_str("----------------------------------------------------------------------\n");

    if report.findings.is_empty() {
        out.push_str("✅ No pipeline security or SLSA provenance vulnerabilities discovered.\n\n");
        return out;
    }

    for (i, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "[{}] {} ({}) - {:?}\n",
            i + 1,
            sanitize_terminal(&f.rule_id, 200),
            sanitize_terminal(&f.title, 500),
            f.severity
        ));
        out.push_str(&format!(
            "    Location: {}:{}:{}\n",
            sanitize_terminal(&f.file_path, 500),
            f.line,
            f.column
        ));
        out.push_str(&format!(
            "    Scope:    {}\n",
            sanitize_terminal(&f.location_path, 500)
        ));
        out.push_str(&format!(
            "    Issue:    {}\n",
            sanitize_terminal(&f.description, 2000)
        ));
        out.push_str(&format!(
            "    Fix:      {}\n\n",
            sanitize_terminal(&f.remediation, 2000)
        ));
    }
    out
}

fn format_mobile_terminal(report: &aegix_mobile::MobileReport) -> String {
    let mut out = String::new();
    out.push_str("\n📱  Aegix Mobile Application Security Audit Report\n");
    out.push_str("======================================================================\n");
    out.push_str(&format!(
        "Target:                 {}\n",
        sanitize_terminal(&report.target_path, 500)
    ));
    out.push_str(&format!(
        "Documents Scanned:      {}\n",
        report.total_documents_scanned
    ));
    out.push_str(&format!(
        "Components Evaluated:   {}\n",
        report.total_components_evaluated
    ));
    out.push_str(&format!(
        "Suppressed:             {}\n",
        report.suppressed_findings_count
    ));
    out.push_str(&format!(
        "Active Findings:        {}\n",
        report.findings.len()
    ));
    out.push_str("----------------------------------------------------------------------\n");

    if report.findings.is_empty() {
        out.push_str(
            "✅ No mobile security vulnerabilities or insecure configurations discovered.\n\n",
        );
        return out;
    }

    for (i, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "[{}] {} ({}) - {:?}\n",
            i + 1,
            sanitize_terminal(&f.rule_id, 200),
            sanitize_terminal(&f.title, 500),
            f.severity
        ));
        out.push_str(&format!(
            "    Location: {}:{}:{}\n",
            sanitize_terminal(&f.file_path, 500),
            f.line,
            f.column
        ));
        out.push_str(&format!(
            "    Scope:    {}\n",
            sanitize_terminal(&f.location_path, 500)
        ));
        out.push_str(&format!(
            "    Issue:    {}\n",
            sanitize_terminal(&f.description, 2000)
        ));
        out.push_str(&format!(
            "    Fix:      {}\n\n",
            sanitize_terminal(&f.remediation, 2000)
        ));
    }
    out
}

#[cfg(test)]
mod init_workflow_tests {
    use super::init_workflow;

    #[test]
    fn generated_workflow_pins_actions_and_installer() {
        let workflow = init_workflow();
        let version = env!("CARGO_PKG_VERSION");

        for pinned in [
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab",
            "github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934",
        ] {
            assert!(workflow.contains(pinned), "missing pinned action: {pinned}");
        }
        assert!(
            workflow.contains(&format!("AEGIX_VERSION: \"{version}\"")),
            "installer version must be pinned: {workflow}"
        );
        assert!(
            workflow.contains("/v${AEGIX_VERSION}/install.sh"),
            "installer script must come from the pinned release tag: {workflow}"
        );
        assert!(
            !workflow.contains("AEGIX/main/install.sh"),
            "installer must not track the mutable main branch"
        );

        // Every `uses:` line must reference a full 40-character commit SHA,
        // not a mutable branch or tag such as @v4.
        for line in workflow
            .lines()
            .filter(|line| line.trim_start().starts_with("uses:"))
        {
            let reference = line
                .split_once('@')
                .map(|(_, rest)| rest.split_whitespace().next().unwrap_or_default())
                .unwrap_or_default();
            assert_eq!(
                reference.len(),
                40,
                "action must be pinned to a commit SHA: {line}"
            );
            assert!(
                reference.chars().all(|c| c.is_ascii_hexdigit()),
                "action pin must be hexadecimal: {line}"
            );
        }
    }
}

#[cfg(test)]
mod output_guard_tests {
    use super::{read_text_input, write_text_output};
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("aegix-cli-output-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn writes_regular_report_file() {
        let dir = temp_dir("regular");
        let path = dir.join("report.json");
        write_text_output(&path, "payload\n").expect("write report");
        assert_eq!(fs::read_to_string(&path).expect("read report"), "payload\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_follow_report_symlink() {
        let dir = temp_dir("symlink");
        let target = dir.join("target.txt");
        let link = dir.join("report.json");
        fs::write(&target, "SENTINEL\n").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let error = write_text_output(&link, "payload\n").expect_err("must refuse symlink");
        assert!(error.to_string().contains("symlink"), "{error}");
        assert_eq!(
            fs::read_to_string(&target).expect("read target"),
            "SENTINEL\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_text_input_over_the_limit() {
        let dir = temp_dir("bounded-read");
        let path = dir.join("large.json");
        fs::write(&path, b"0123456789").expect("write input");

        let error = read_text_input(&path, 4).expect_err("must reject oversized input");
        assert!(error.to_string().contains("limit") || error.to_string().contains("exceeds"));
        let _ = fs::remove_dir_all(&dir);
    }
}
