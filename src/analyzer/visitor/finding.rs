//! Shared finding construction for visitor detections.
use super::{Detector, ast_util::source_column};
use crate::{
    model::{Finding, Location, Severity, compute_fingerprint},
    rules::RULES,
};
use proc_macro2::Span;

impl Detector<'_> {
    pub(super) fn add(&mut self, id: &str, sev: Severity, span: Span, msg: String) {
        let meta = RULES.iter().find(|r| r.id == id);
        let sl = span.start();
        let en = span.end();
        let line = sl.line.max(1);
        let col = source_column(sl.column);
        let end_line = en.line.max(line);
        let end_column = source_column(en.column);
        let snippet = self
            .line_index
            .line_str(line)
            .map(str::trim)
            .map(str::to_owned);
        let rel = self.path.display().to_string();
        let normalized = snippet.as_deref().unwrap_or(&msg);
        let fingerprint = compute_fingerprint(self.crate_name, id, &rel, normalized);
        self.findings.push(Finding {
            rule_id: id.into(),
            slug: meta.map(|m| m.slug).unwrap_or("unknown").into(),
            severity: sev,
            crate_name: self.crate_name.into(),
            crate_version: self.version.into(),
            target_kind: self.kind,
            location: Location {
                file: self.path.to_path_buf(),
                line,
                column: col,
                end_line,
                end_column,
            },
            message: msg,
            snippet,
            rationale: meta.map(|m| m.description).unwrap_or("").into(),
            fingerprint,
            suppressed: false,
            suppression_reason: None,
        })
    }
}
