#![forbid(unsafe_code)]
use cargo_buildguard::{
    ScanOptions,
    cli::{Cli, Format},
    model::Severity,
    output::{human, json, sarif},
    run_scan,
};
use clap::Parser;
use std::{fs, io::Write, path::PathBuf, str::FromStr};

fn main() {
    std::process::exit(run())
}
fn run() -> i32 {
    let mut args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "buildguard") {
        args.remove(1);
    }
    let cli = Cli::parse_from(args);
    if cli.init_config {
        let path = PathBuf::from("buildguard.toml");
        if path.exists() && !cli.force {
            eprintln!("buildguard.toml already exists (use --force to replace it)");
            return 2;
        }
        if let Err(e) = fs::write(&path, cargo_buildguard::config::starter_config_toml()) {
            eprintln!("cannot write {}: {e}", path.display());
            return 2;
        }
        return 0;
    }
    if cli.list_rules {
        for r in cargo_buildguard::rules::RULES {
            println!(
                "{} {:8} {:8} {}",
                r.id, r.slug, r.default_severity, r.description
            )
        }
        return 0;
    }
    let fail = match cli.fail_on.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("none") => None,
        Some(value) => match Severity::from_str(value) {
            Ok(x) => Some(x),
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        },
        None => None,
    };
    if let Some(value) = cli.min_severity.as_deref() {
        if let Err(e) = Severity::from_str(value) {
            eprintln!("{e}");
            return 2;
        }
    }
    let opts = ScanOptions {
        path: cli.path,
        manifest_path: cli.manifest_path,
        config: cli.config.clone(),
        offline: cli.offline,
        locked: cli.locked,
        workspace_only: cli.workspace_only,
        deps_only: cli.deps_only,
        scan_build_scripts: !cli.no_build_scripts,
        scan_proc_macros: !cli.no_proc_macros,
        fail_on: fail,
        baseline: cli.baseline,
        write_baseline: cli.write_baseline,
    };
    let mut report = match run_scan(&opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let config_path = cli.config.clone().or_else(|| {
        let p = PathBuf::from("buildguard.toml");
        p.exists().then_some(p)
    });
    let loaded_config = match config_path {
        Some(path) => match cargo_buildguard::config::load_config(&path) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        },
        None => None,
    };
    let configured = loaded_config
        .as_ref()
        .map(|c| c.policy.fail_on)
        .unwrap_or(Some(Severity::High));
    let threshold = if cli.fail_on.is_some() {
        fail
    } else {
        configured
    };
    let failed = threshold.is_some_and(|t| {
        report
            .findings
            .iter()
            .any(|f| !f.suppressed && f.severity >= t)
    });
    let min = cli
        .min_severity
        .as_deref()
        .and_then(|s| Severity::from_str(s).ok())
        .or_else(|| loaded_config.as_ref().map(|c| c.policy.min_severity))
        .unwrap_or(Severity::Low);
    report
        .findings
        .retain(|f| f.severity >= min || f.suppressed);
    let mut rendered = match cli.format {
        Format::Human => human::render(&report, cli.color),
        Format::Json => match json::render(&report) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        },
        Format::Sarif => match sarif::render(&report) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{e}");
                return 2;
            }
        },
    };
    if matches!(cli.format, Format::Human) {
        rendered.push_str(&format!("Exit status: {}\n", if failed { 1 } else { 0 }));
    }
    if let Some(path) = cli.output {
        if let Err(e) = fs::File::create(&path).and_then(|mut f| f.write_all(rendered.as_bytes())) {
            eprintln!("cannot write {}: {e}", path.display());
            return 2;
        }
    } else {
        print!("{rendered}")
    }
    if failed { 1 } else { 0 }
}
