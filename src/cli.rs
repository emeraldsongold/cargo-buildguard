//! Command line argument definitions.
use clap::{Parser, ValueEnum};
use std::path::PathBuf;
/// Supported report formats.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Format {
    /// Human-readable diagnostics.
    Human,
    /// JSON report.
    Json,
    /// SARIF 2.1.0 report.
    Sarif,
    /// GitHub Actions annotations.
    Github,
    /// GitHub-flavored Markdown.
    Markdown,
}
/// ANSI color policy.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ColorMode {
    /// Detect terminal and `NO_COLOR`.
    Auto,
    /// Always use color.
    Always,
    /// Never use color.
    Never,
}
/// Command line interface.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "cargo-buildguard",
    version,
    about = "Statically analyze Rust build scripts and proc-macro crates"
)]
pub struct Cli {
    /// Cargo manifest path.
    #[arg(long)]
    pub manifest_path: Option<PathBuf>,
    /// Standalone Rust file or directory.
    #[arg(long)]
    pub path: Option<PathBuf>,
    /// Configuration path.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Write a starter configuration.
    #[arg(long)]
    pub init_config: bool,
    /// Replace an existing config when initializing.
    #[arg(long)]
    pub force: bool,
    /// Output format.
    #[arg(long, value_enum, default_value = "human")]
    pub format: Format,
    /// Report output path.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Failure threshold.
    #[arg(long)]
    pub fail_on: Option<String>,
    /// Minimum displayed severity.
    #[arg(long)]
    pub min_severity: Option<String>,
    /// Scan workspace packages only.
    #[arg(long)]
    pub workspace_only: bool,
    /// Scan third-party dependencies only.
    #[arg(long)]
    pub deps_only: bool,
    /// Skip proc macros.
    #[arg(long)]
    pub no_proc_macros: bool,
    /// Skip build scripts.
    #[arg(long)]
    pub no_build_scripts: bool,
    /// Use offline metadata.
    #[arg(long)]
    pub offline: bool,
    /// Require locked dependencies.
    #[arg(long)]
    pub locked: bool,
    /// Baseline file.
    #[arg(long)]
    pub baseline: Option<PathBuf>,
    /// Write active finding fingerprints.
    #[arg(long)]
    pub write_baseline: Option<PathBuf>,
    /// List rule registry.
    #[arg(long)]
    pub list_rules: bool,
    /// Disable source-level inline suppressions.
    #[arg(long)]
    pub no_inline_ignores: bool,
    /// Compare against a previous lockfile.
    #[arg(long)]
    pub diff_lockfile: Option<PathBuf>,
    /// Compare against Cargo.lock at a git ref.
    #[arg(long)]
    pub diff_git: Option<String>,
    /// Explain one rule.
    #[arg(long)]
    pub explain: Option<String>,
    /// Color policy.
    #[arg(long, value_enum, default_value = "auto")]
    pub color: ColorMode,
}
