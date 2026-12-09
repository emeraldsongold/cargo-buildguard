//! Rust source analysis modules.
pub mod entropy;
pub mod imports;
pub mod line_index;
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
    match syn::parse_file(source) {
        Ok(file) => analyze_parsed_source(
            source,
            &file,
            path,
            crate_name,
            version,
            kind,
            inline_ignores,
        ),
        Err(error) => analyze_parse_error(
            source,
            path,
            crate_name,
            version,
            kind,
            inline_ignores,
            &error.to_string(),
        ),
    }
}

/// Return parse diagnostics for a source whose parse result was already cached.
pub fn analyze_parse_error(
    source: &str,
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    inline_ignores: bool,
    message: &str,
) -> Vec<Finding> {
    let line_index = line_index::LineIndex::new(source);
    let mut findings = vec![parse_finding(path, crate_name, version, kind, message)];
    findings.extend(unicode_findings(
        source,
        &line_index,
        path,
        crate_name,
        version,
        kind,
    ));
    if inline_ignores {
        suppressions::apply_source(source, &mut findings);
    }
    findings
}

/// Analyze cached AST/source data without parsing the file again.
pub fn analyze_parsed_source(
    source: &str,
    file: &syn::File,
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    inline_ignores: bool,
) -> Vec<Finding> {
    let line_index = line_index::LineIndex::new(source);
    let mut findings = visitor::analyze(file, &line_index, path, crate_name, version, kind);
    findings.extend(unicode_findings(
        source,
        &line_index,
        path,
        crate_name,
        version,
        kind,
    ));
    if inline_ignores {
        suppressions::apply_source(source, &mut findings);
    }
    findings
}
fn unicode_findings(
    source: &str,
    line_index: &line_index::LineIndex<'_>,
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
) -> Vec<Finding> {
    let mut result = Vec::new();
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
            let identity = format!("{line}:{col}:{cp}");
            result.push(build_finding(
                path, crate_name, version, kind, "BG013", "trojan-source-unicode",
                Severity::Critical, line, col, line, col + 1, msg,
                line_index.line_str(line).map(str::to_owned),
                "Bidirectional controls and invisible formatting characters can disguise source behavior during review.",
                &identity,
            ));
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
    let message = "file exceeds the 10 MiB analysis limit; file skipped";
    build_finding(
        path,
        crate_name,
        version,
        kind,
        "BG012",
        "parse-error",
        Severity::Low,
        1,
        1,
        1,
        1,
        message.into(),
        None,
        "Large files are skipped to bound memory use",
        message,
    )
}
fn parse_finding(
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    message: &str,
) -> Finding {
    build_finding(
        path,
        crate_name,
        version,
        kind,
        "BG012",
        "parse-error",
        Severity::Low,
        1,
        1,
        1,
        1,
        format!("unable to analyze source: {message}"),
        None,
        "Invalid Rust syntax prevents complete static analysis",
        message,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_finding(
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    rule_id: &str,
    slug: &str,
    severity: Severity,
    line: usize,
    column: usize,
    end_line: usize,
    end_column: usize,
    message: String,
    snippet: Option<String>,
    rationale: &str,
    identity: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        slug: slug.into(),
        severity,
        crate_name: crate_name.into(),
        crate_version: version.into(),
        target_kind: kind,
        location: Location {
            file: path.to_path_buf(),
            line,
            column,
            end_line,
            end_column,
        },
        message,
        snippet,
        rationale: rationale.into(),
        fingerprint: compute_fingerprint(
            crate_name,
            rule_id,
            &path.display().to_string(),
            identity,
        ),
        suppressed: false,
        suppression_reason: None,
    }
}
