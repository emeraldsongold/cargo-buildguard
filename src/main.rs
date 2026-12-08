#![forbid(unsafe_code)]
use cargo_buildguard::{
    ScanOptions,
    cli::{Cli, Format},
    model::Severity,
    output::{github, human, json, markdown, sarif},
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
    if let Some(id) = cli.explain.as_deref() {
        if let Some(rule) = cargo_buildguard::rules::RULES
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(id))
        {
            let (why, risky, safe) = guide(rule.id);
            println!(
                "{} — {}\nDefault severity: {}\nWhy this matters: {}\nRisky example: `{}`\nSafe alternative: {}\nAllowlist: add `rules = [\"{}\"]` with a reason to buildguard.toml, or use `// buildguard:ignore {} -- reviewed reason`.",
                rule.id, rule.slug, rule.default_severity, why, risky, safe, rule.id, rule.id
            );
            return 0;
        }
        eprintln!("unknown rule ID {id}; valid IDs are BG001 through BG015");
        return 2;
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
        no_inline_ignores: cli.no_inline_ignores,
        diff_lockfile: cli.diff_lockfile,
        diff_git: cli.diff_git,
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
        Format::Github => github::render(&report),
        Format::Markdown => markdown::render(&report, failed),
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

fn guide(id: &str) -> (&'static str, &'static str, &'static str) {
    match id {
        "BG001" => (
            "Build-time commands inherit the builder's privileges.",
            "Command::new(\"curl\").arg(url).status()",
            "Use pinned, reviewed build inputs and avoid shell or downloader commands.",
        ),
        "BG002" => (
            "Build-time networking can fetch mutable or attacker-controlled code.",
            "reqwest::blocking::get(url)",
            "Vendor or checksum required inputs before the build.",
        ),
        "BG003" => (
            "Environment values may contain CI credentials and signing material.",
            "std::env::var(\"GITHUB_TOKEN\")",
            "Read only documented Cargo variables and pass secrets outside build scripts.",
        ),
        "BG004" => (
            "Sensitive home and system files can expose credentials.",
            "std::fs::read_to_string(\"~/.ssh/id_rsa\")",
            "Restrict file access to explicit project inputs.",
        ),
        "BG005" => (
            "Build-time writes can alter the checkout or later build steps.",
            "std::fs::write(\"../src/lib.rs\", payload)",
            "Write generated files only below OUT_DIR.",
        ),
        "BG006" => (
            "Loading an untrusted library executes native code in the build process.",
            "libloading::Library::new(path)",
            "Use statically linked, reviewed dependencies.",
        ),
        "BG007" => (
            "Unsafe code and FFI bypass Rust's memory and API guarantees.",
            "unsafe { foreign_call() }",
            "Prefer safe Rust APIs and isolate unavoidable FFI.",
        ),
        "BG008" => (
            "Opaque encoded data can conceal executable payloads.",
            "let payload = decode(\"...large blob...\")",
            "Keep generated assets reviewable and verify their provenance.",
        ),
        "BG009" => (
            "External includes can pull unexpected source into a build.",
            "include_str!(\"../../outside.txt\")",
            "Keep included paths inside the reviewed source tree.",
        ),
        "BG010" => (
            "Cargo directives can change compiler flags and downstream artifacts.",
            "println!(\"cargo:rustc-link-arg=-Wl,...\")",
            "Emit only documented directives required by the package.",
        ),
        "BG011" => (
            "Build dependencies run with build-time privileges and can add risky capabilities.",
            "[build-dependencies]\nunknown-helper = \"*\"",
            "Pin and review build dependencies; remove unused ones.",
        ),
        "BG012" => (
            "Unparsed source leaves parts of the security scan incomplete.",
            "fn build( {",
            "Fix syntax errors so the complete file can be inspected.",
        ),
        "BG013" => (
            "Invisible controls can make reviewed source appear different from compiler interpretation.",
            r#"let safe = "admin\u{202E}nimda";"#,
            "Remove bidi controls and invisible formatting characters from source.",
        ),
        "BG014" => (
            "Raw syscalls and executable memory can implement fileless loaders.",
            "libc::mprotect(ptr, len, PROT_EXEC)",
            "Avoid raw memory execution and use ordinary, auditable APIs.",
        ),
        "BG015" => (
            "Proc macros run during builds and IDE indexing and can inspect host files.",
            "std::fs::read_to_string(\"/home/user/.ssh/id_rsa\")",
            "Keep proc macros deterministic and limit reads to manifest-relative project inputs.",
        ),
        _ => (
            "Review the reported capability in its build-time context.",
            "suspicious_call()",
            "Remove or constrain the behavior to explicit, reviewed inputs.",
        ),
    }
}
