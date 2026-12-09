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
    run_scan_with_config(options, &cfg)
}

/// Analyze sources using a configuration already loaded by the caller.
pub fn run_scan_with_config(
    options: &ScanOptions,
    cfg: &Config,
) -> Result<ScanReport, BuildguardError> {
    if options.diff_lockfile.is_some() && options.diff_git.is_some() {
        return Err(crate::diff::DiffError::ConflictingModes.into());
    }
    let mut discovery = discover_targets(options, cfg)?;
    let diff_filter = apply_diff_filter(options, &mut discovery)?;
    normalize_report_paths(&mut discovery, options);
    let findings = post_process_findings(options, cfg, std::mem::take(&mut discovery.findings))?;
    assemble_report(discovery, findings, diff_filter)
}

fn discover_targets(
    options: &ScanOptions,
    cfg: &Config,
) -> Result<discovery::Discovery, BuildguardError> {
    Ok(discover(&DiscoveryOptions {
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
        inline_ignores: !options.no_inline_ignores,
    })?)
}

fn apply_diff_filter(
    options: &ScanOptions,
    discovery: &mut discovery::Discovery,
) -> Result<Option<String>, BuildguardError> {
    if options.diff_lockfile.is_some() || options.diff_git.is_some() {
        let old = crate::diff::previous_packages(options, options.manifest_path.as_deref())?;
        let current_path = options
            .manifest_path
            .as_deref()
            .unwrap_or(std::path::Path::new("Cargo.toml"));
        let current_lock = find_current_lockfile(current_path);
        let current = crate::diff::read_packages(&current_lock)?;
        let changed: std::collections::HashSet<_> = current.difference(&old).cloned().collect();
        discovery
            .findings
            .retain(|f| changed.contains(&(f.crate_name.clone(), f.crate_version.clone())));
        discovery
            .packages
            .retain(|p| changed.contains(&(p.name.clone(), p.version.clone())));
        Ok(Some(format!(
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
        )))
    } else {
        Ok(None)
    }
}

fn post_process_findings(
    options: &ScanOptions,
    cfg: &Config,
    mut findings: Vec<Finding>,
) -> Result<Vec<Finding>, BuildguardError> {
    let allowlist = cfg.allow.iter().map(CompiledAllow::new).collect::<Vec<_>>();
    findings.retain(|f| !cfg.policy.disabled_rules.iter().any(|r| r == &f.rule_id));
    for finding in &mut findings {
        if let Some(allow) = allowlist.iter().find(|allow| allow.matches(finding)) {
            finding.suppressed = true;
            finding.suppression_reason = Some(allow.reason.to_owned());
        }
    }
    let baseline = options
        .baseline
        .as_deref()
        .map(Baseline::read)
        .transpose()?;
    if let Some(b) = baseline {
        let fingerprints = b
            .entries
            .iter()
            .map(|entry| entry.fingerprint.as_str())
            .collect::<std::collections::HashSet<_>>();
        for f in &mut findings {
            if fingerprints.contains(f.fingerprint.as_str()) {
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
    Ok(findings)
}

fn assemble_report(
    discovery: discovery::Discovery,
    findings: Vec<Finding>,
    diff_filter: Option<String>,
) -> Result<ScanReport, BuildguardError> {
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
        scanned_packages: discovery.packages,
        scanned_files: discovery.files,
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
    let text = model::normalize_display_path(&relative, None);
    if text.starts_with('/') || text.as_bytes().get(1) == Some(&b':') {
        format!(
            "external/{crate_name}/{}",
            path.file_name().unwrap_or_default().to_string_lossy()
        )
    } else {
        text
    }
}
struct CompiledAllow<'a> {
    crate_matcher: Option<globset::GlobMatcher>,
    version_matcher: OptionalGlob,
    path_matcher: OptionalGlob,
    rules: &'a [String],
    reason: &'a str,
}
impl<'a> CompiledAllow<'a> {
    fn new(rule: &'a config::AllowRule) -> Self {
        Self {
            crate_matcher: compile_glob(&rule.crate_pattern),
            version_matcher: OptionalGlob::compile(rule.version.as_deref()),
            path_matcher: OptionalGlob::compile(rule.path.as_deref()),
            rules: &rule.rules,
            reason: &rule.reason,
        }
    }
    fn matches(&self, finding: &Finding) -> bool {
        self.crate_matcher
            .as_ref()
            .is_some_and(|g| g.is_match(&finding.crate_name))
            && self.version_matcher.matches(&finding.crate_version)
            && (self.rules.is_empty()
                || self.rules.iter().any(|r| r == "*" || r == &finding.rule_id))
            && self
                .path_matcher
                .matches(finding.location.file.to_string_lossy().as_ref())
    }
}
enum OptionalGlob {
    Unset,
    Valid(globset::GlobMatcher),
    Invalid,
}
impl OptionalGlob {
    fn compile(pattern: Option<&str>) -> Self {
        match pattern {
            None => Self::Unset,
            Some(pattern) => compile_glob(pattern).map_or(Self::Invalid, Self::Valid),
        }
    }
    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Unset => true,
            Self::Valid(matcher) => matcher.is_match(value),
            Self::Invalid => false,
        }
    }
}
fn compile_glob(pattern: &str) -> Option<globset::GlobMatcher> {
    globset::Glob::new(pattern)
        .ok()
        .map(|glob| glob.compile_matcher())
}
