//! Timestamp parsing helpers shared by envelope verification and trust keys.

use crate::error::BundleError;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub(crate) fn parse_timestamp(
    field: &'static str,
    value: &str,
) -> Result<OffsetDateTime, BundleError> {
    OffsetDateTime::parse(value, &Rfc3339).map_err(|error| BundleError::InvalidTimestamp {
        field,
        value: value.to_string(),
        reason: error.to_string(),
    })
}

pub(crate) fn format_timestamp(value: OffsetDateTime) -> String {
    value
        .to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}
