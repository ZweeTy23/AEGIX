#![deny(unsafe_code)]

//! # Aegix SCA
//!
//! Software Composition Analysis (SCA) and Supply Chain Security Engine.
//! Provides dependency parsing (Cargo, npm, pip requirements/Poetry/uv/Pipfile, and Go modules),
//! standard CycloneDX and SPDX SBOM generation, semver-based advisory matching, and an
//! opt-in OSV.dev client with a resilient local cache.

pub mod bundle;
pub mod db;
pub mod engine;
pub mod error;
pub mod models;
pub mod osv;
pub mod parsers;
pub mod sbom;
pub mod traits;

pub use bundle::parse_advisory_bundle;
pub use db::VulnerabilityDatabase;
pub use engine::ScaEngine;
pub use error::ScaError;
pub use models::{
    normalize_package_name, normalize_pypi_name, Ecosystem, Package, ScaFinding, ScaReport,
    Vulnerability,
};
pub use traits::{LockfileParser, ScaAnalyzer};
