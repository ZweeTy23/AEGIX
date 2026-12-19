use crate::db::VulnerabilityDatabase;
use crate::error::ScaError;
use crate::models::{ScaFinding, ScaReport};
use crate::parsers::{
    CargoLockParser, GoModParser, GoSumParser, NpmLockParser, PipfileLockParser, PoetryLockParser,
    RequirementsTxtParser, UvLockParser,
};
use crate::traits::{LockfileParser, ScaAnalyzer};
use aegix_core::read_to_string_bounded;
use aegix_core::sarif::{Message, ReportingDescriptor, SarifLevel, SarifLog, SarifResult};
use async_trait::async_trait;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Maximum size of a single lockfile (16 MiB). Real lockfiles are far smaller;
/// the cap prevents a malicious or generated file from exhausting memory.
const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;

/// Production SCA Engine for lockfile discovery, SBOM extraction, and vulnerability matching.
pub struct ScaEngine {
    db: VulnerabilityDatabase,
    parsers: Vec<Box<dyn LockfileParser>>,
}

impl Default for ScaEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScaEngine {
    fn default_parsers() -> Vec<Box<dyn LockfileParser>> {
        vec![
            Box::new(CargoLockParser::new()),
            Box::new(NpmLockParser::new()),
            Box::new(RequirementsTxtParser::new()),
            Box::new(PoetryLockParser::new()),
            Box::new(UvLockParser::new()),
            Box::new(PipfileLockParser::new()),
            Box::new(GoModParser::new()),
            Box::new(GoSumParser::new()),
        ]
    }

    pub fn new() -> Self {
        Self {
            db: VulnerabilityDatabase::embedded(),
            parsers: Self::default_parsers(),
        }
    }

    pub fn with_database(db: VulnerabilityDatabase) -> Self {
        Self {
            db,
            parsers: Self::default_parsers(),
        }
    }

    /// Returns true when the given path is a lockfile this engine understands.
    pub fn can_parse(&self, path: &Path) -> bool {
        self.parsers.iter().any(|parser| parser.can_parse(path))
    }

    /// Converts an SCA scan report into standard OASIS SARIF v2.1.0 telemetry.
    pub fn to_sarif_log(&self, report: &ScaReport) -> SarifLog {
        let mut sarif_log = SarifLog::new("Aegix SCA", env!("CARGO_PKG_VERSION"));

        for finding in &report.findings {
            let level = if finding.vulnerability.cvss >= 7.0 {
                SarifLevel::Error
            } else {
                SarifLevel::Warning
            };

            let message = format!(
                "Known vulnerability {} ({}) in dependency {}@{}. {}",
                finding.vulnerability.id,
                finding.vulnerability.cve.as_deref().unwrap_or("N/A"),
                finding.package.name,
                finding.package.version,
                finding.vulnerability.summary
            );

            let mut result = SarifResult::new(&finding.vulnerability.id, level, message);

            // Point at the lockfile that produced this finding. Older
            // deserialized reports have no per-finding lockfile, so fall back
            // to the first scanned lockfile.
            let file_str = if finding.lockfile.as_os_str().is_empty() {
                report
                    .lockfiles_scanned
                    .first()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|| "lockfile".to_string())
            } else {
                finding.lockfile.to_string_lossy().to_string()
            };

            let line = finding.package.line.unwrap_or(1).max(1);
            result.add_location(&file_str, line, Some(1), Some(line), Some(1));

            // Set Tri-Factor risk score properties
            result.with_tri_factor(
                finding.vulnerability.cvss,
                finding.vulnerability.epss,
                finding.reachability,
            );

            // Attach structured package/advisory metadata for downstream prioritizers
            if let Some(serde_json::Value::Object(ref mut props)) = result.properties {
                props.insert(
                    "package".to_string(),
                    serde_json::json!(finding.package.name),
                );
                props.insert(
                    "version".to_string(),
                    serde_json::json!(finding.package.version),
                );
                props.insert("purl".to_string(), serde_json::json!(finding.package.purl));
                if let Some(ref cve) = finding.vulnerability.cve {
                    props.insert("cve".to_string(), serde_json::json!(cve));
                }
                if let Some(ref fixed) = finding.vulnerability.fixed_version {
                    props.insert("fixedVersion".to_string(), serde_json::json!(fixed));
                }
            }

            // Compute deterministic BLAKE3/SHA-256 fingerprint
            result.compute_deterministic_fingerprint();

            sarif_log.add_result(result);

            // Register rule descriptor if not already present
            let rule = ReportingDescriptor {
                id: finding.vulnerability.id.clone(),
                name: finding.vulnerability.cve.clone(),
                short_description: Message {
                    text: finding.vulnerability.summary.clone(),
                },
                full_description: Some(Message {
                    text: finding.vulnerability.details.clone(),
                }),
                help_uri: Some(format!(
                    "https://osv.dev/vulnerability/{}",
                    finding.vulnerability.id
                )),
            };

            sarif_log.add_rule(rule);
        }

        sarif_log
    }
}

#[async_trait]
impl ScaAnalyzer for ScaEngine {
    async fn scan(&self, target: &Path) -> Result<ScaReport, ScaError> {
        let mut report = ScaReport::new(target.to_path_buf());

        let mut lockfiles = Vec::new();
        let metadata = std::fs::symlink_metadata(target)?;

        if metadata.file_type().is_symlink() {
            return Err(ScaError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to follow symlink target '{}'", target.display()),
            )));
        }

        if metadata.file_type().is_file() {
            if !self.parsers.iter().any(|parser| parser.can_parse(target)) {
                return Err(ScaError::UnsupportedFormat(target.to_path_buf()));
            }
            lockfiles.push(target.to_path_buf());
        } else if metadata.file_type().is_dir() {
            for entry in WalkDir::new(target)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    // Never filter out the scan root itself. A root of "."
                    // (or any hidden directory) would otherwise suppress the
                    // entire traversal.
                    if e.path() == target {
                        return true;
                    }
                    let file_name = e.file_name().to_string_lossy();
                    !file_name.starts_with('.')
                        && file_name != "target"
                        && file_name != "node_modules"
                        && file_name != "vendor"
                        && file_name != "dist"
                })
            {
                let entry = entry.map_err(|err| {
                    ScaError::Io(std::io::Error::other(format!(
                        "failed to traverse '{}': {}",
                        target.display(),
                        err
                    )))
                })?;

                // Never follow a symlink discovered during traversal.
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                if self.parsers.iter().any(|parser| parser.can_parse(path)) {
                    lockfiles.push(path.to_path_buf());
                }
            }
        } else {
            return Err(ScaError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "SCA target '{}' is not a regular file or directory",
                    target.display()
                ),
            )));
        }

        // `go.mod` already carries checksums from its sibling `go.sum`. When
        // both are present in the same directory, scanning `go.sum` separately
        // would double-count the module set, so skip it in favor of `go.mod`.
        let go_mod_dirs: HashSet<PathBuf> = lockfiles
            .iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name == "go.mod")
            })
            .filter_map(|path| path.parent().map(Path::to_path_buf))
            .collect();
        if !go_mod_dirs.is_empty() {
            lockfiles.retain(|path| {
                let is_go_sum = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name == "go.sum");
                !(is_go_sum && path.parent().is_some_and(|dir| go_mod_dirs.contains(dir)))
            });
        }

        report.lockfiles_scanned = lockfiles.clone();

        for lockfile in lockfiles {
            let content = read_to_string_bounded(&lockfile, MAX_LOCKFILE_BYTES)?;
            for parser in &self.parsers {
                if parser.can_parse(&lockfile) {
                    let packages = parser.parse(&lockfile, &content)?;
                    for pkg in packages {
                        let is_direct = pkg.is_direct;
                        let vulns = self.db.find_vulnerabilities(&pkg);

                        for v in vulns {
                            let reachability = if is_direct { 1.0 } else { 0.6 };
                            let tri_factor_raw = v.cvss * v.epss * reachability;
                            let tri_factor_score = (tri_factor_raw * 100.0).round() / 100.0;

                            report.findings.push(ScaFinding {
                                package: pkg.clone(),
                                vulnerability: v,
                                reachability,
                                tri_factor_score,
                                lockfile: lockfile.clone(),
                            });
                        }

                        if is_direct {
                            report.direct_dependencies += 1;
                        } else {
                            report.transitive_dependencies += 1;
                        }

                        report.packages.push(pkg);
                    }
                    break;
                }
            }
        }

        report.total_packages = report.packages.len();

        Ok(report)
    }
}
