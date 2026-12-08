//! Rust source analysis modules.
pub mod entropy;
pub mod imports;
pub mod manifest;
pub mod visitor;

use crate::model::{Finding, Location, Severity, TargetKind, compute_fingerprint};
use std::{fs, io::Read, path::Path};
/// Maximum source-file size analyzed, in bytes.
pub const MAX_SOURCE_BYTES: u64 = 10 * 1024 * 1024;
/// Analyze one source file and return findings, including parse failures.
pub fn analyze_file(
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
) -> Vec<Finding> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.len() > MAX_SOURCE_BYTES => {
            return vec![large_file_finding(path, crate_name, version, kind)];
        }
        Err(error) => {
            return vec![parse_finding(
                path,
                crate_name,
                version,
                kind,
                &format!("cannot read source metadata: {error}"),
            )];
        }
        _ => {}
    }
    let source = match fs::File::open(path).and_then(|file| {
        let mut bytes = Vec::new();
        file.take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    }) {
        Ok(bytes) if bytes.len() as u64 > MAX_SOURCE_BYTES => {
            return vec![large_file_finding(path, crate_name, version, kind)];
        }
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(source) => source,
            Err(error) => {
                return vec![parse_finding(
                    path,
                    crate_name,
                    version,
                    kind,
                    &error.to_string(),
                )];
            }
        },
        Err(e) => {
            return vec![parse_finding(
                path,
                crate_name,
                version,
                kind,
                &e.to_string(),
            )];
        }
    };
    match syn::parse_file(&source) {
        Ok(file) => visitor::analyze(&file, &source, path, crate_name, version, kind),
        Err(e) => vec![parse_finding(
            path,
            crate_name,
            version,
            kind,
            &e.to_string(),
        )],
    }
}
pub(super) fn large_file_finding(
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
) -> Finding {
    let file = path.to_path_buf();
    let message = "file exceeds the 10 MiB analysis limit; file skipped";
    Finding {
        rule_id: "BG012".into(),
        slug: "parse-error".into(),
        severity: Severity::Low,
        crate_name: crate_name.into(),
        crate_version: version.into(),
        target_kind: kind,
        location: Location {
            file: file.clone(),
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 1,
        },
        message: message.into(),
        snippet: None,
        rationale: "Large files are skipped to bound memory use".into(),
        fingerprint: compute_fingerprint(crate_name, "BG012", &file.display().to_string(), message),
        suppressed: false,
        suppression_reason: None,
    }
}
fn parse_finding(
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    message: &str,
) -> Finding {
    let file = path.to_path_buf();
    let norm = message.to_string();
    Finding {
        rule_id: "BG012".into(),
        slug: "parse-error".into(),
        severity: Severity::Low,
        crate_name: crate_name.into(),
        crate_version: version.into(),
        target_kind: kind,
        location: Location {
            file: file.clone(),
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 1,
        },
        message: format!("unable to analyze source: {message}"),
        snippet: None,
        rationale: "Invalid Rust syntax prevents complete static analysis".into(),
        fingerprint: compute_fingerprint(crate_name, "BG012", &file.display().to_string(), &norm),
        suppressed: false,
        suppression_reason: None,
    }
}
