//! Rust source analysis modules.
pub mod entropy;
pub mod imports;
pub mod manifest;
pub mod suppressions;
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
    analyze_file_with_suppressions(path, crate_name, version, kind, false)
}

/// Analyze a Rust file and optionally apply inline directives from the already loaded source.
pub fn analyze_file_with_suppressions(
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    inline_ignores: bool,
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
    analyze_source_with_suppressions(&source, path, crate_name, version, kind, inline_ignores)
}

/// Analyze already loaded source, allowing discovery to reuse module-walk reads.
pub fn analyze_source_with_suppressions(
    source: &str,
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    inline_ignores: bool,
) -> Vec<Finding> {
    let mut findings = match syn::parse_file(source) {
        Ok(file) => visitor::analyze(&file, source, path, crate_name, version, kind),
        Err(error) => vec![parse_finding(
            path,
            crate_name,
            version,
            kind,
            &error.to_string(),
        )],
    };
    findings.extend(unicode_findings(source, path, crate_name, version, kind));
    if inline_ignores {
        suppressions::apply_source(source, &mut findings);
    }
    findings
}
fn unicode_findings(
    source: &str,
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
) -> Vec<Finding> {
    let mut result = Vec::new();
    let lines = source.lines().collect::<Vec<_>>();
    let mut seen = std::collections::HashSet::new();
    let mut line = 1usize;
    let mut col = 1usize;
    let mut byte_offset = 0usize;
    for ch in source.chars() {
        let cp = ch as u32;
        let suspicious = (0x202a..=0x202e).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || [0x200e, 0x200f, 0x061c, 0x200b, 0x200c, 0x200d].contains(&cp)
            || (cp == 0xfeff && byte_offset > 3);
        if suspicious && seen.insert((line, cp)) {
            let msg = format!("suspicious invisible Unicode codepoint U+{cp:04X}");
            result.push(Finding {
                rule_id: "BG013".into(),
                slug: "trojan-source-unicode".into(),
                severity: Severity::Critical,
                crate_name: crate_name.into(),
                crate_version: version.into(),
                target_kind: kind,
                location: Location {
                    file: path.to_path_buf(), line, column: col, end_line: line, end_column: col + 1,
                },
                message: msg.clone(),
                snippet: lines.get(line - 1).map(|s| (*s).to_owned()),
                rationale: "Bidirectional controls and invisible formatting characters can disguise source behavior during review.".into(),
                fingerprint: compute_fingerprint(crate_name, "BG013", &path.display().to_string(), &format!("{line}:{col}:{cp}")),
                suppressed: false,
                suppression_reason: None,
            });
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
        byte_offset += ch.len_utf8();
    }
    result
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
