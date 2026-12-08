//! JSON report renderer.
use crate::model::ScanReport;
/// Serialize a report as pretty JSON.
pub fn render(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}
