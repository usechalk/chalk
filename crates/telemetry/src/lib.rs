//! Chalk Telemetry — Optional, anonymous telemetry (opt-in only).
//!
//! When enabled (`[chalk.telemetry] enabled = true`), `chalk serve` reports
//! anonymous usage statistics (version, enabled features, student count
//! ranges) shortly after startup and once a day, to help prioritize
//! development. Never reports PII or identifying information. Off, nothing
//! is built that could send.

pub mod collector;
pub mod models;
pub mod reporter;

pub use collector::{TelemetryCollector, TelemetryInput};
pub use models::TelemetryReport;
pub use reporter::{Cadence, ScheduledReports, TelemetryReporter};

/// Returns whether the telemetry feature is enabled by default.
pub fn is_enabled() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_enabled_returns_false_by_default() {
        assert!(!is_enabled());
    }

    #[test]
    fn conforms_to_tla_telemetry_default() {
        let spec = chalk_formal::Spec::load("Telemetry");
        spec.assert_value("OnByDefault", is_enabled());
    }
}
