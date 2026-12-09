//! GitHub Actions workflow command annotations.
use crate::model::{Finding, ScanReport, normalize_display_path};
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
pub fn escape_property(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}
fn annotation(f: &Finding) -> String {
    let level = f.severity.github_level();
    let file = normalize_display_path(&f.location.file, None);
    format!(
        "::{level} file={},line={},col={},endLine={},endColumn={},title={} ({})::{}\n",
        escape_property(&file),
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
        assert_eq!(
            super::escape_property("C:\\work,a%file"),
            "C%3A\\work%2Ca%25file"
        );
    }
}
