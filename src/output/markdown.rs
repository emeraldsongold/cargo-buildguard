//! GitHub-flavored Markdown report.
use crate::model::{ScanReport, normalize_display_path};
pub fn render(report: &ScanReport, failed: bool) -> String {
    let mut out = String::new();
    out.push_str(if failed {
        "# ❌ Fail\n\n"
    } else {
        "# ✅ Pass\n\n"
    });
    out.push_str("| Metric | Count |\n| --- | ---: |\n");
    out.push_str(&format!("| Packages scanned | {} |\n| Files scanned | {} |\n| Critical | {} |\n| High | {} |\n| Medium | {} |\n| Low | {} |\n| Suppressed | {} |\n",report.scanned_packages.len(),report.scanned_files,report.summary.critical,report.summary.high,report.summary.medium,report.summary.low,report.summary.suppressed));
    if let Some(filter) = &report.diff_filter {
        out.push_str(&format!("\nDependency filter: {}\n", filter));
    }
    out.push_str(
        "\n| Severity | Rule | Crate | Location | Message |\n| --- | --- | --- | --- | --- |\n",
    );
    for f in report.findings.iter().filter(|f| !f.suppressed) {
        let loc = format!(
            "{}:{}:{}",
            normalize_display_path(&f.location.file, None),
            f.location.line,
            f.location.column
        );
        out.push_str(&format!(
            "| {} | {} | {} | `{}` | {} |\n",
            f.severity,
            f.rule_id,
            pipe(&f.crate_name),
            code_span(&loc),
            pipe(&f.message)
        ));
    }
    out
}
fn code_span(s: &str) -> String {
    let longest = s
        .split(|ch| ch != '`')
        .map(str::len)
        .max()
        .unwrap_or_default();
    let fence = "`".repeat(longest.saturating_add(1));
    let escaped = s.replace(['\n', '\r'], " ").replace('|', "\\|");
    format!("{fence}{escaped}{fence}")
}
fn pipe(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}
