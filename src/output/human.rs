//! Human-readable diagnostics.
use crate::{
    cli::ColorMode,
    model::{ScanReport, Severity},
};
use std::io::IsTerminal;
/// Render findings and the scan summary.
pub fn render(r: &ScanReport, color: ColorMode) -> String {
    let use_color = match color {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
        }
    };
    let mut s = String::new();
    let mut names = std::collections::BTreeMap::<String, Vec<_>>::new();
    for f in &r.findings {
        names.entry(f.crate_name.clone()).or_default().push(f)
    }
    for (name, findings) in names {
        s.push_str(&format!("\n{name}\n"));
        for f in findings {
            let badge = match f.severity {
                Severity::Critical => "CRITICAL",
                Severity::High => "HIGH",
                Severity::Medium => "MEDIUM",
                Severity::Low => "LOW",
            };
            let color_code = match f.severity {
                Severity::Critical | Severity::High => "31",
                Severity::Medium => "33",
                Severity::Low => "36",
            };
            let b = if use_color {
                format!("\x1b[{color_code}m[{badge}]\x1b[0m")
            } else {
                format!("[{badge}]")
            };
            s.push_str(&format!(
                "{b} {} {} {}:{}:{}{}\n  {}\n",
                f.rule_id,
                f.slug,
                f.location.file.display(),
                f.location.line,
                f.location.column,
                if f.suppressed { " [suppressed]" } else { "" },
                f.message
            ));
            if let Some(x) = &f.snippet {
                s.push_str(&format!(
                    "  {x}\n  {}^\n",
                    " ".repeat(f.location.column.saturating_sub(1))
                ))
            }
        }
    }
    if let Some(filter) = &r.diff_filter {
        s.push_str(&format!("\nDependency filter: {filter}\n"));
    }
    s.push_str(&format!("\nSummary: {} package(s), {} file(s); low {}, medium {}, high {}, critical {}; suppressed {}\n",r.scanned_packages.len(),r.scanned_files,r.summary.low,r.summary.medium,r.summary.high,r.summary.critical,r.summary.suppressed));
    s
}
