//! Public report and finding data types.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, fmt, path::PathBuf, str::FromStr};

/// Finding severity, ordered from least to most severe.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational risk.
    Low,
    /// Moderate risk.
    Medium,
    /// Serious risk.
    High,
    /// Immediate or severe risk.
    Critical,
}
impl Severity {
    /// Canonical SARIF result level.
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "note",
        }
    }
    /// Canonical GitHub annotation level.
    pub const fn github_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "notice",
        }
    }
    /// Canonical uppercase human label.
    pub const fn human_label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }
}
impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Low => "low",
                Self::Medium => "medium",
                Self::High => "high",
                Self::Critical => "critical",
            }
        )
    }
}
impl FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(format!("unknown severity: {s}")),
        }
    }
}

/// Kind of source analyzed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// Cargo build script.
    BuildScript,
    /// A local module reachable from a build script.
    BuildScriptHelper,
    /// A procedural macro crate source file.
    ProcMacro,
    /// Cargo manifest.
    Manifest,
    /// Directly selected Rust source.
    StandaloneFile,
}
/// One-based source location.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// Source file.
    #[serde(serialize_with = "serialize_path_forward_slashes")]
    pub file: PathBuf,
    /// Starting line.
    pub line: usize,
    /// Starting column.
    pub column: usize,
    /// Ending line.
    pub end_line: usize,
    /// Ending column.
    pub end_column: usize,
}
/// A security finding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    /// Rule identifier.
    pub rule_id: String,
    /// Stable rule slug.
    pub slug: String,
    /// Severity.
    pub severity: Severity,
    /// Package name.
    pub crate_name: String,
    /// Package version.
    pub crate_version: String,
    /// Source kind.
    pub target_kind: TargetKind,
    /// Source span.
    pub location: Location,
    /// Human-readable diagnostic.
    pub message: String,
    /// Source excerpt.
    pub snippet: Option<String>,
    /// Explanation of the risk.
    pub rationale: String,
    /// Stable line-independent identifier.
    pub fingerprint: String,
    /// Whether suppressed by policy or baseline.
    pub suppressed: bool,
    /// Suppression explanation.
    pub suppression_reason: Option<String>,
}
/// Per-severity finding counts.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    /// Low severity count.
    pub low: usize,
    /// Medium severity count.
    pub medium: usize,
    /// High severity count.
    pub high: usize,
    /// Critical severity count.
    pub critical: usize,
    /// Suppressed count.
    pub suppressed: usize,
}
/// A package considered during scanning.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScannedPackage {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Package root.
    #[serde(serialize_with = "serialize_path_forward_slashes")]
    pub manifest_path: PathBuf,
}
fn serialize_path_forward_slashes<S>(
    path: &std::path::Path,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&normalize_display_path(path, None))
}
/// Normalize a path-like string for portable reports.
pub fn forward_slashes(value: &str) -> Cow<'_, str> {
    if value.contains('\\') {
        Cow::Owned(value.replace('\\', "/"))
    } else {
        Cow::Borrowed(value)
    }
}
/// Normalize a display path to workspace-relative forward-slash form when possible.
pub fn normalize_display_path(path: &std::path::Path, root: Option<&std::path::Path>) -> String {
    let path = root
        .and_then(|root| path.strip_prefix(root).ok())
        .unwrap_or(path);
    forward_slashes(&path.to_string_lossy()).into_owned()
}
/// Complete scan result.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanReport {
    /// Dependency delta filter, when enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default)]
    pub diff_filter: Option<String>,
    /// Report schema version.
    pub schema_version: String,
    /// Analyzer version.
    pub tool_version: String,
    /// Packages examined.
    pub scanned_packages: Vec<ScannedPackage>,
    /// Number of source/manifest files examined.
    pub scanned_files: usize,
    /// Findings.
    pub findings: Vec<Finding>,
    /// Aggregate counts.
    pub summary: ScanSummary,
}
/// Stable identifier for a finding, independent of source line shifts.
pub fn compute_fingerprint(
    crate_name: &str,
    rule_id: &str,
    relative_file: &str,
    normalized_snippet_or_msg: &str,
) -> String {
    let mut h = Sha256::new();
    let portable_file = forward_slashes(relative_file);
    for part in [
        crate_name,
        rule_id,
        &portable_file,
        normalized_snippet_or_msg,
    ] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = [0; 32];
    for (index, byte) in h.finalize()[..16].iter().copied().enumerate() {
        encoded[index * 2] = HEX[(byte >> 4) as usize];
        encoded[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    // All bytes come from the ASCII hex table.
    String::from_utf8(encoded.to_vec()).expect("hex output is valid UTF-8")
}
