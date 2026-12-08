//! GitHub Actions workflow command annotations.
use crate::model::{Finding, ScanReport, Severity};
pub fn render(report: &ScanReport) -> String {
    report
        .findings
        .iter()
        .filter(|f| !f.suppressed)
        .map(annotation)
        .collect()
}
pub fn escape(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}
fn annotation(f: &Finding) -> String {
    let level = match f.severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "notice",
    };
    let file = f.location.file.to_string_lossy().replace('\\', "/");
    format!(
        "::{level} file={},line={},col={},endLine={},endColumn={},title={} ({})::{}\n",
        escape(&file),
        f.location.line,
        f.location.column,
        f.location.end_line,
        f.location.end_column,
        f.rule_id,
        f.slug,
        escape(&f.message)
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn escapes_github_annotation_message_characters() {
        assert_eq!(super::escape("a%b\rc\nd"), "a%25b%0Dc%0Ad");
    }
}
