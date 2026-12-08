//! Inline source suppression directives.
use crate::model::Finding;
use std::collections::HashMap;

/// Apply directives in source files. `ignore-next-line` applies to the immediately following
/// physical line; blank and attribute-only lines are not skipped.
pub fn apply(findings: &mut [Finding]) {
    let mut cache = HashMap::new();
    for finding in findings.iter_mut() {
        let path = &finding.location.file;
        let source = cache
            .entry(path.clone())
            .or_insert_with(|| std::fs::read_to_string(path).ok());
        let Some(source) = source.as_deref() else {
            continue;
        };
        let lines: Vec<&str> = source.lines().collect();
        let target = finding.location.line;
        for (idx, line) in lines.iter().enumerate() {
            let Some((directive, tail)) = line.split_once("buildguard:") else {
                continue;
            };
            let _ = directive;
            let rest = tail.trim_start();
            let (kind, rest) = if let Some(r) = rest.strip_prefix("ignore-next-line") {
                ("next", r)
            } else if let Some(r) = rest.strip_prefix("ignore") {
                ("same", r)
            } else {
                continue;
            };
            let (ids, reason) = rest
                .trim()
                .split_once("--")
                .map_or((rest.trim(), None), |(a, b)| (a.trim(), Some(b.trim())));
            let applies_line = if kind == "next" {
                idx + 2 == target
            } else {
                idx + 1 == target
            };
            if !applies_line {
                continue;
            }
            let ids_match = ids
                .split(',')
                .map(str::trim)
                .any(|id| id == "*" || id.eq_ignore_ascii_case(&finding.rule_id));
            if ids_match {
                finding.suppressed = true;
                finding.suppression_reason = Some(
                    reason
                        .filter(|s| !s.is_empty())
                        .map_or_else(|| "inline suppression".into(), |s| format!("inline: {s}")),
                );
                break;
            }
        }
    }
}
