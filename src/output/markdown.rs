//! GitHub-flavored Markdown report.
use crate::model::{ScanReport, Severity};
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
            f.location.file.to_string_lossy().replace('\\', "/"),
            f.location.line,
            f.location.column
        );
        out.push_str(&format!(
            "| {} | {} | {} | `{}` | {} |\n",
            f.severity,
            f.rule_id,
            pipe(&f.crate_name),
            pipe(&loc),
            pipe(&f.message)
        ));
    }
    out
}
fn pipe(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}
#[allow(dead_code)]
fn _severity(_: Severity) {}
