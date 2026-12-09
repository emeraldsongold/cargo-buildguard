//! SARIF 2.1.0 report renderer.
use crate::{
    model::{ScanReport, normalize_display_path},
    rules::RULES,
};
use serde::Serialize;

#[derive(Serialize)]
struct Sarif<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run<'a>; 1],
}
#[derive(Serialize)]
struct Run<'a> {
    tool: Tool<'a>,
    results: Vec<ResultItem<'a>>,
}
#[derive(Serialize)]
struct Tool<'a> {
    driver: Driver<'a>,
}
#[derive(Serialize)]
struct Driver<'a> {
    name: &'static str,
    version: &'a str,
    rules: Vec<Rule<'a>>,
}
#[derive(Serialize)]
struct Rule<'a> {
    id: &'static str,
    name: &'static str,
    #[serde(rename = "shortDescription")]
    short_description: Text<'a>,
    #[serde(rename = "helpUri")]
    help_uri: &'static str,
}
#[derive(Serialize)]
struct Text<'a> {
    text: &'a str,
}
#[derive(Serialize)]
struct ResultItem<'a> {
    #[serde(rename = "ruleId")]
    rule_id: &'a str,
    level: &'static str,
    message: Text<'a>,
    locations: [LocationItem; 1],
    #[serde(rename = "partialFingerprints")]
    partial_fingerprints: Fingerprint<'a>,
}
#[derive(Serialize)]
struct LocationItem {
    #[serde(rename = "physicalLocation")]
    physical_location: PhysicalLocation,
}
#[derive(Serialize)]
struct PhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: Artifact,
    region: Region,
}
#[derive(Serialize)]
struct Artifact {
    uri: String,
}
#[derive(Serialize)]
struct Region {
    #[serde(rename = "startLine")]
    start_line: usize,
    #[serde(rename = "startColumn")]
    start_column: usize,
}
#[derive(Serialize)]
struct Fingerprint<'a> {
    #[serde(rename = "primaryLocationLineHash")]
    primary_location_line_hash: &'a str,
}

/// Serialize a report as SARIF 2.1.0.
pub fn render(report: &ScanReport) -> Result<String, serde_json::Error> {
    let rules = RULES
        .iter()
        .map(|rule| Rule {
            id: rule.id,
            name: rule.name,
            short_description: Text {
                text: rule.description,
            },
            help_uri: rule.help_uri,
        })
        .collect();
    let results = report
        .findings
        .iter()
        .map(|finding| ResultItem {
            rule_id: &finding.rule_id,
            level: finding.severity.sarif_level(),
            message: Text {
                text: &finding.message,
            },
            locations: [LocationItem {
                physical_location: PhysicalLocation {
                    artifact_location: Artifact {
                        uri: artifact_uri(&finding.location.file),
                    },
                    region: Region {
                        start_line: finding.location.line,
                        start_column: finding.location.column,
                    },
                },
            }],
            partial_fingerprints: Fingerprint {
                primary_location_line_hash: &finding.fingerprint,
            },
        })
        .collect();
    serde_json::to_string_pretty(&Sarif {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [Run {
            tool: Tool {
                driver: Driver {
                    name: "cargo-buildguard",
                    version: &report.tool_version,
                    rules,
                },
            },
            results,
        }],
    })
}

fn artifact_uri(path: &std::path::Path) -> String {
    let path = normalize_display_path(path, None);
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
