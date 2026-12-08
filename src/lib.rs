#![forbid(unsafe_code)]
//! Static security analysis for Rust build scripts and procedural macro crates.
pub mod analyzer;
pub mod baseline;
pub mod cli;
pub mod config;
pub mod diff;
pub mod discovery;
pub mod model;
pub mod output;
pub mod rules;

pub use baseline::Baseline;
use baseline::BaselineEntry;
pub use config::Config;
use config::load_config;
use discovery::{DiscoveryOptions, discover};
use model::ScanSummary;
pub use model::{Finding, ScanReport, Severity};
use std::path::PathBuf;
use thiserror::Error;

/// Stable public rule identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleId(pub String);
/// Options for an embedded scan.
#[derive(Clone, Debug, Default)]
pub struct ScanOptions {
    /// Direct path scan.
    pub path: Option<PathBuf>,
    /// Cargo manifest path.
    pub manifest_path: Option<PathBuf>,
    /// Config path.
    pub config: Option<PathBuf>,
    /// Offline metadata.
    pub offline: bool,
    /// Locked metadata.
    pub locked: bool,
    /// Workspace-only scan.
    pub workspace_only: bool,
    /// Dependency-only scan.
    pub deps_only: bool,
    /// Scan build scripts.
    pub scan_build_scripts: bool,
    /// Scan proc-macros.
    pub scan_proc_macros: bool,
    /// Fail threshold override.
    pub fail_on: Option<Severity>,
    /// Disable inline source suppressions.
    pub no_inline_ignores: bool,
    /// Older lockfile used for package delta filtering.
    pub diff_lockfile: Option<PathBuf>,
    /// Git ref used for package delta filtering.
    pub diff_git: Option<String>,
    /// Baseline path.
    pub baseline: Option<PathBuf>,
    /// Write baseline path.
    pub write_baseline: Option<PathBuf>,
}
/// Library operation error.
#[derive(Debug, Error)]
pub enum BuildguardError {
    /// Configuration error.
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    /// Discovery error.
    #[error(transparent)]
    Discovery(#[from] discovery::DiscoveryError),
    /// Baseline error.
    #[error(transparent)]
    Baseline(#[from] baseline::BaselineError),
    /// Diff lockfile error.
    #[error("lockfile diff error: {0}")]
    Diff(#[from] diff::DiffError),
    /// Output file error.
    #[error("cannot write {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}
/// Analyze sources selected by the options and return a report.
pub fn run_scan(options: &ScanOptions) -> Result<ScanReport, BuildguardError> {
    let cfg = if let Some(p) = &options.config {
        load_config(p)?
    } else if PathBuf::from("buildguard.toml").exists() {
        load_config(&PathBuf::from("buildguard.toml"))?
    } else {
        Config::default()
    };
    let mut d = discover(&DiscoveryOptions {
        path: options.path.clone(),
        manifest_path: options.manifest_path.clone(),
        offline: options.offline,
        locked: options.locked,
        workspace_only: options.workspace_only,
        deps_only: options.deps_only,
        scan_workspace: cfg.policy.scan_workspace,
        scan_dependencies: cfg.policy.scan_dependencies,
        build_scripts: options.scan_build_scripts && cfg.policy.scan_build_scripts,
        proc_macros: options.scan_proc_macros && cfg.policy.scan_proc_macros,
    })?;
    if !options.no_inline_ignores {
        crate::analyzer::suppressions::apply(&mut d.findings);
    }
    let diff_filter = if options.diff_lockfile.is_some() || options.diff_git.is_some() {
        let old = crate::diff::previous_packages(options, options.manifest_path.as_deref())?;
        let current_path = options
            .manifest_path
            .as_deref()
            .unwrap_or(std::path::Path::new("Cargo.toml"));
        let current_lock = find_current_lockfile(current_path);
        let current = crate::diff::read_packages(&current_lock)?;
        let changed: std::collections::HashSet<_> = current.difference(&old).cloned().collect();
        d.findings
            .retain(|f| changed.contains(&(f.crate_name.clone(), f.crate_version.clone())));
        d.packages
            .retain(|p| changed.contains(&(p.name.clone(), p.version.clone())));
        Some(format!(
            "new or version-changed packages vs {} ({} package(s))",
            if options.diff_git.is_some() {
                options.diff_git.as_deref().unwrap_or("")
            } else {
                options
                    .diff_lockfile
                    .as_ref()
                    .map_or("lockfile", |p| p.to_str().unwrap_or("lockfile"))
            },
            changed.len()
        ))
    } else {
        None
    };
    normalize_report_paths(&mut d, options);
    let mut findings = d.findings;
    findings.retain(|f| !cfg.policy.disabled_rules.iter().any(|r| r == &f.rule_id));
    for f in &mut findings {
        for a in &cfg.allow {
            let crate_ok = glob_match(&a.crate_pattern, &f.crate_name);
            let version_ok = a
                .version
                .as_deref()
                .is_none_or(|v| glob_match(v, &f.crate_version));
            let rule_ok = a.rules.is_empty() || a.rules.iter().any(|r| r == "*" || r == &f.rule_id);
            let path_ok = a
                .path
                .as_deref()
                .is_none_or(|p| glob_match(p, &f.location.file.to_string_lossy()));
            if crate_ok && version_ok && rule_ok && path_ok {
                f.suppressed = true;
                f.suppression_reason = Some(a.reason.clone());
                break;
            }
        }
    }
    let baseline = options
        .baseline
        .as_deref()
        .map(Baseline::read)
        .transpose()?;
    if let Some(b) = baseline {
        for f in &mut findings {
            if b.entries.iter().any(|e| e.fingerprint == f.fingerprint) {
                f.suppressed = true;
                f.suppression_reason = Some("baseline".into())
            }
        }
    }
    let active: Vec<&Finding> = findings.iter().filter(|f| !f.suppressed).collect();
    if let Some(path) = &options.write_baseline {
        let entries = active
            .iter()
            .map(|f| BaselineEntry {
                fingerprint: f.fingerprint.clone(),
                rule_id: f.rule_id.clone(),
                crate_name: f.crate_name.clone(),
                file: f.location.file.display().to_string(),
            })
            .collect();
        Baseline {
            schema_version: "1.0".into(),
            entries,
        }
        .write(path)?
    }
    let mut summary = ScanSummary::default();
    for f in &findings {
        match f.severity {
            Severity::Low => summary.low += 1,
            Severity::Medium => summary.medium += 1,
            Severity::High => summary.high += 1,
            Severity::Critical => summary.critical += 1,
        }
        if f.suppressed {
            summary.suppressed += 1
        }
    }
    Ok(ScanReport {
        schema_version: "1.0".into(),
        diff_filter,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        scanned_packages: d.packages,
        scanned_files: d.files,
        findings,
        summary,
    })
}
fn find_current_lockfile(manifest: &std::path::Path) -> PathBuf {
    let mut dir = manifest
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    loop {
        let candidate = dir.join("Cargo.lock");
        if candidate.is_file() {
            return candidate;
        }
        let Some(parent) = dir.parent() else {
            return candidate;
        };
        dir = parent;
    }
}
fn normalize_report_paths(d: &mut discovery::Discovery, options: &ScanOptions) {
    let cargo_root = options
        .manifest_path
        .as_deref()
        .and_then(std::path::Path::parent)
        .unwrap_or_else(|| std::path::Path::new("."));
    for finding in &mut d.findings {
        let root = if let Some(path) = &options.path {
            if path.is_file() {
                path.parent().unwrap_or_else(|| std::path::Path::new("."))
            } else {
                path.as_path()
            }
        } else {
            d.packages
                .iter()
                .find(|p| p.name == finding.crate_name)
                .and_then(|p| p.manifest_path.parent())
                .unwrap_or(cargo_root)
        };
        let normalized = relative_portable_path(&finding.location.file, root, &finding.crate_name);
        finding.location.file = PathBuf::from(&normalized);
        let identity = finding.snippet.as_deref().unwrap_or(&finding.message);
        finding.fingerprint = model::compute_fingerprint(
            &finding.crate_name,
            &finding.rule_id,
            &normalized,
            identity,
        );
    }
    for package in &mut d.packages {
        let normalized = relative_portable_path(&package.manifest_path, cargo_root, &package.name);
        package.manifest_path = PathBuf::from(normalized);
    }
}
fn relative_portable_path(
    path: &std::path::Path,
    root: &std::path::Path,
    crate_name: &str,
) -> String {
    let canonical_root = std::fs::canonicalize(root).ok();
    let canonical_path = std::fs::canonicalize(path).ok();
    let relative = path.strip_prefix(root).ok().or_else(|| {
        canonical_path
            .as_deref()?
            .strip_prefix(canonical_root.as_deref()?)
            .ok()
    });
    let Some(relative) = relative else {
        return format!(
            "external/{crate_name}/{}",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
    };
    let relative = relative.to_path_buf();
    let text = relative.to_string_lossy().replace('\\', "/");
    if text.starts_with('/') || text.as_bytes().get(1) == Some(&b':') {
        format!(
            "external/{crate_name}/{}",
            path.file_name().unwrap_or_default().to_string_lossy()
        )
    } else {
        text
    }
}
fn glob_match(pattern: &str, value: &str) -> bool {
    globset::Glob::new(pattern)
        .ok()
        .and_then(|g| g.compile_matcher().is_match(value).then_some(()))
        .is_some()
}
