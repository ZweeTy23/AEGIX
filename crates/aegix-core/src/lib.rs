#![deny(unsafe_code)]

pub mod baseline;
pub mod config;
pub mod error;
pub mod hash;
pub mod ocsf;
pub mod safe_fs;
pub mod sarif;
pub mod suppression;
pub mod text;
pub mod yaml;

pub use baseline::{AegixBaseline, BaselineFindingEntry};
pub use config::{AegixConfig, LoadedConfig};
pub use error::{AegixError, ConfigError, ProcessError};
pub use hash::hex_lower;
pub use ocsf::{
    OcsfFindingInfo, OcsfProduct, OcsfSeverity, OcsfVulnerability, OcsfVulnerabilityFinding,
};
pub use safe_fs::{
    is_regular_file_no_follow, open_regular_nofollow, read_bytes_bounded, read_to_string_bounded,
    regular_file_len_no_follow, remove_symlink, replace_file, write_file_within,
    DEFAULT_MAX_FILE_BYTES,
};
pub use sarif::{
    ArtifactChange, ArtifactLocation, CodeFlow, Confidence, Driver, Fix, Location, Message,
    PhysicalLocation, Region, Replacement, ReportingDescriptor, Run, SarifLevel, SarifLog,
    SarifResult, ThreadFlow, ThreadFlowLocation, Tool,
};
pub use suppression::SuppressionMap;
pub use text::{sanitize_markdown_cell, sanitize_terminal};
