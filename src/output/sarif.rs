//! SARIF 2.1.0 report renderer.
use crate::{
    model::{ScanReport, Severity, forward_slashes},
    rules::RULES,
};
use serde_json::{Value, json};

/// Serialize a report as SARIF 2.1.0.
pub fn render(report: &ScanReport) -> Result<String, serde_json::Error> {
    let rules = RULES
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.name,
                "shortDescription": { "text": rule.description },
                "helpUri": rule.help_uri,
            })
        })
        .collect::<Vec<_>>();
    let results = report
        .findings
        .iter()
        .map(|finding| {
            json!({
                "ruleId": finding.rule_id,
                "level": match finding.severity {
                    Severity::Critical | Severity::High => "error",
                    Severity::Medium => "warning",
                    Severity::Low => "note",
                },
                "message": { "text": finding.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": artifact_uri(&finding.location.file),
                        },
                        "region": {
                            "startLine": finding.location.line,
                            "startColumn": finding.location.column,
                        },
                    }
                }],
                "partialFingerprints": {
                    "primaryLocationLineHash": finding.fingerprint,
                },
            })
        })
        .collect::<Vec<Value>>();
    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "cargo-buildguard",
                "version": report.tool_version,
                "rules": rules,
            }},
            "results": results,
        }],
    }))
}

fn artifact_uri(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let path = forward_slashes(&raw);
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    #[test]
    fn artifact_paths_are_forward_slash_uris_with_percent_encoding() {
        let path = std::path::Path::new("src/a b,#.rs");
        assert_eq!(super::artifact_uri(path), "src/a%20b%2C%23.rs");
    }
}
