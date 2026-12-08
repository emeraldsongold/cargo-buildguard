use cargo_buildguard::{ScanOptions, run_scan};
use std::{fs, path::PathBuf};
use tempfile::tempdir;

fn scan(src: &str) -> cargo_buildguard::ScanReport {
    let d = tempdir().expect("tempdir");
    let p = d.path().join("input.rs");
    fs::write(&p, src).expect("source");
    run_scan(&ScanOptions {
        path: Some(p),
        scan_build_scripts: true,
        scan_proc_macros: true,
        ..ScanOptions::default()
    })
    .expect("scan")
}
#[test]
fn detects_rules_and_severity_escalations() {
    let r = scan(
        r#"
use std::{fs, net::TcpStream};
use std::process::Command as Runner;
fn main(){
 let _=Runner::new("sh"); let _=Command::new("pkg-config");
 let _=TcpStream::connect("localhost:3");
 let _=std::env::var("GITHUB_TOKEN"); let _=std::env::var("CUSTOM_VAR");
 let _="/home/a/.ssh/id_rsa";
 let _=fs::write("/tmp/out", "x"); let _=fs::write(std::env::var("OUT_DIR").unwrap(), "x");
 let _=libloading::Library::new("x"); unsafe { let _=1; }
 let _="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
 let _=include_bytes!("../payload.bin");
 println!("cargo:rustc-env=RUSTFLAGS=-C link-arg=x");
}
"#,
    );
    let has = |id: &str, sev| {
        r.findings
            .iter()
            .any(|f| f.rule_id == id && f.severity == sev)
    };
    assert!(has("BG001", cargo_buildguard::model::Severity::Critical));
    assert!(has("BG001", cargo_buildguard::model::Severity::High));
    assert!(has("BG002", cargo_buildguard::model::Severity::Critical));
    assert!(has("BG003", cargo_buildguard::model::Severity::Critical));
    assert!(has("BG003", cargo_buildguard::model::Severity::High));
    assert!(has("BG004", cargo_buildguard::model::Severity::Critical));
    assert!(has("BG005", cargo_buildguard::model::Severity::High));
    assert!(has("BG006", cargo_buildguard::model::Severity::High));
    assert!(has("BG007", cargo_buildguard::model::Severity::Medium));
    assert!(r.findings.iter().any(|f| f.rule_id == "BG008"));
    assert!(r.findings.iter().any(|f| f.rule_id == "BG009"));
    assert!(r.findings.iter().any(|f| f.rule_id == "BG010"));
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule_id == "BG005" && f.severity == cargo_buildguard::model::Severity::Low)
    );
}
#[test]
fn parse_error_and_fingerprint_are_stable() {
    let r = scan("fn { broken");
    assert!(r.findings.iter().any(|f| f.rule_id == "BG012"));
    let a = cargo_buildguard::model::compute_fingerprint(
        "x",
        "BG001",
        "build.rs",
        "Command::new(\"sh\")",
    );
    let b = cargo_buildguard::model::compute_fingerprint(
        "x",
        "BG001",
        "build.rs",
        "Command::new(\"sh\")",
    );
    assert_eq!(a, b);
}
#[test]
fn path_directory_scans_manifests_and_sources() {
    let d = tempdir().expect("tempdir");
    fs::write(
        d.path().join("Cargo.toml"),
        "[build-dependencies]\nbase64='1'\n",
    )
    .expect("manifest");
    fs::write(
        d.path().join("build.rs"),
        "fn main(){ std::process::Command::new(\"curl\"); }",
    )
    .expect("source");
    let r = run_scan(&ScanOptions {
        path: Some(PathBuf::from(d.path())),
        scan_build_scripts: true,
        scan_proc_macros: true,
        ..ScanOptions::default()
    })
    .expect("scan");
    assert!(r.findings.iter().any(|f| f.rule_id == "BG001"));
    assert!(r.findings.iter().any(|f| f.rule_id == "BG011"));
}

#[test]
fn benign_build_script_has_no_high_or_critical_findings() {
    let r = scan(
        r#"
fn main() {
 let out_dir = std::env::var("OUT_DIR").unwrap();
 let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
 let _target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
 println!("cargo::rerun-if-changed=build.rs");
 std::fs::write(std::path::PathBuf::from(out_dir).join("generated.rs"), "// generated");
}
"#,
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.severity >= cargo_buildguard::model::Severity::High)
    );
}
#[test]
fn starter_config_is_parseable() {
    let cfg = cargo_buildguard::config::starter_config_toml();
    assert!(toml::from_str::<cargo_buildguard::config::Config>(&cfg).is_ok());
}

#[test]
fn helper_module_and_proc_macro_are_discovered_offline() {
    let d = tempdir().expect("tempdir");
    let root = d.path();
    fs::create_dir_all(root.join("crate/src")).expect("dirs");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers=['crate']\nresolver='2'\n",
    )
    .expect("workspace");
    fs::write(root.join("crate/Cargo.toml"), "[package]\nname='fixture'\nversion='0.1.0'\nedition='2021'\nbuild='build.rs'\n[lib]\nproc-macro=true\n").expect("manifest");
    fs::write(
        root.join("crate/build.rs"),
        "mod helper; fn main() { helper::run(); }",
    )
    .expect("build script");
    fs::write(
        root.join("crate/helper.rs"),
        "pub fn run(){std::process::Command::new(\"curl\");}",
    )
    .expect("helper");
    fs::write(
        root.join("crate/src/lib.rs"),
        "extern crate proc_macro; fn x(){std::process::Command::new(\"sh\");}",
    )
    .expect("proc macro source");
    let r = run_scan(&ScanOptions {
        manifest_path: Some(root.join("Cargo.toml")),
        offline: true,
        workspace_only: true,
        scan_build_scripts: true,
        scan_proc_macros: true,
        ..ScanOptions::default()
    })
    .expect("scan");
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule_id == "BG001" && f.location.file.ends_with("helper.rs"))
    );
    assert!(
        r.findings
            .iter()
            .any(|f| f.target_kind == cargo_buildguard::model::TargetKind::ProcMacro)
    );
}

#[test]
fn config_allowlist_suppresses_and_baseline_survives_line_shifts() {
    let d = tempdir().expect("tempdir");
    let source = d.path().join("input.rs");
    let baseline = d.path().join("baseline.json");
    fs::write(&source, "fn main(){std::process::Command::new(\"curl\");}").expect("source");
    let options = ScanOptions {
        path: Some(source.clone()),
        scan_build_scripts: true,
        scan_proc_macros: true,
        ..ScanOptions::default()
    };
    let mut write = options.clone();
    write.write_baseline = Some(baseline.clone());
    let first = run_scan(&write).expect("first scan");
    assert!(!first.findings.is_empty());
    fs::write(&source, "\n\nfn main(){std::process::Command::new(\"curl\");}\nfn another(){std::process::Command::new(\"pkg-config\");}").expect("updated source");
    let mut with_baseline = options.clone();
    with_baseline.baseline = Some(baseline);
    let second = run_scan(&with_baseline).expect("baseline scan");
    assert!(second.findings.iter().any(|f| f.suppressed));
    assert!(second.findings.iter().any(|f| !f.suppressed));
    let config = d.path().join("buildguard.toml");
    fs::write(
        &config,
        "[[allow]]\ncrate='standalone'\nrules=['BG001']\nreason='reviewed'\n",
    )
    .expect("config");
    let mut allowed = options;
    allowed.config = Some(config);
    let report = run_scan(&allowed).expect("allow scan");
    assert!(report.findings.iter().all(|f| f.suppressed));
}

#[test]
fn proc_macro_cfg_test_items_are_ignored_but_build_script_cfg_is_scanned() {
    let d = tempdir().expect("tempdir");
    let file = d.path().join("lib.rs");
    fs::write(&file, "struct T; impl T { #[cfg(test)] fn fake_method(){std::process::Command::new(\"curl\");} } #[cfg(test)] mod tests { fn fake(){std::process::Command::new(\"curl\");} } #[cfg(not(test))] fn always_active(){std::process::Command::new(\"curl\");} fn live(){std::process::Command::new(\"curl\");}").expect("source");
    let proc = cargo_buildguard::analyzer::analyze_file(
        &file,
        "fixture",
        "0.1.0",
        cargo_buildguard::model::TargetKind::ProcMacro,
    );
    assert_eq!(proc.iter().filter(|f| f.rule_id == "BG001").count(), 2);
    fs::write(
        &file,
        "#[cfg(test)] fn still_scanned(){std::process::Command::new(\"curl\");}",
    )
    .expect("build source");
    let build = cargo_buildguard::analyzer::analyze_file(
        &file,
        "fixture",
        "0.1.0",
        cargo_buildguard::model::TargetKind::BuildScript,
    );
    assert!(build.iter().any(|f| f.rule_id == "BG001"));
}

#[test]
fn macro_strings_and_concatenated_cargo_directives_are_scanned() {
    let r = scan(
        r#"
fn sample(home: &str) {
    let _ = concat!(".s", "sh");
    let _ = format!("{}/.ssh/id_rsa", home);
    println!("{}", concat!("cargo:rustc-link", "-arg=-Wl,--as-needed"));
}
"#,
    );
    assert!(r.findings.iter().any(|f| f.rule_id == "BG004"));
    assert!(r.findings.iter().any(|f| f.rule_id == "BG010"));
}

#[test]
fn large_sources_emit_bg012_and_symlink_cycles_are_not_followed() {
    let d = tempdir().expect("tempdir");
    let large = d.path().join("large.rs");
    fs::write(&large, vec![b' '; 10 * 1024 * 1024 + 1]).expect("large file");
    let report = run_scan(&ScanOptions {
        path: Some(large),
        ..ScanOptions::default()
    })
    .expect("scan large file");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG012" && f.message.contains("10 MiB"))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let tree = d.path().join("tree");
        fs::create_dir_all(&tree).expect("tree");
        fs::write(tree.join("one.rs"), "fn main() {}").expect("source");
        symlink(&tree, tree.join("loop")).expect("symlink cycle");
        let report = run_scan(&ScanOptions {
            path: Some(tree),
            ..ScanOptions::default()
        })
        .expect("scan cycle");
        assert_eq!(report.scanned_files, 1);
    }
}

#[test]
fn report_paths_and_fingerprints_are_workspace_relative_and_portable() {
    let scan_in = || {
        let d = tempdir().expect("tempdir");
        let source = d.path().join("src").join("build.rs");
        fs::create_dir_all(source.parent().expect("parent")).expect("src dir");
        fs::write(&source, "fn main(){std::process::Command::new(\"curl\");}").expect("source");
        let report = run_scan(&ScanOptions {
            path: Some(d.path().to_path_buf()),
            ..ScanOptions::default()
        })
        .expect("scan");
        (report, d)
    };
    let (a, _a_dir) = scan_in();
    let (b, _b_dir) = scan_in();
    assert_eq!(
        a.findings[0].location.file.to_string_lossy(),
        "src/build.rs"
    );
    assert_eq!(a.findings[0].fingerprint, b.findings[0].fingerprint);
    let json: serde_json::Value =
        serde_json::from_str(&cargo_buildguard::output::json::render(&a).expect("json"))
            .expect("report json");
    assert_eq!(json["findings"][0]["location"]["file"], "src/build.rs");
    let sarif: serde_json::Value =
        serde_json::from_str(&cargo_buildguard::output::sarif::render(&a).expect("sarif"))
            .expect("sarif json");
    assert_eq!(
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/build.rs"
    );
}

#[test]
fn v020_bindings_unicode_syscalls_and_inline_suppressions() {
    let report = scan(concat!(
        "const BIN: &str = \"curl\";\n",
        "const KEY: &str = \"AWS_SECRET_ACCESS_KEY\";\n",
        "fn first() { let _ = Command::new(BIN); let k = KEY; let _ = env::var(k); }\n",
        "fn second() { let out = env::var(\"OUT_DIR\")?; let dest = PathBuf::from(out).join(\"gen.rs\"); fs::write(&dest, \"x\"); }\n",
        "fn third() { unsafe { libc::mprotect(ptr, 1, 2); } }\n",
        "fn fourth() { unsafe { VirtualAlloc(0, 1, 2, 4); } }\n",
        "fn fifth() { unsafe { memfd_create(\"x\", 0); } }\n",
        "// café is ordinary text\n",
        "fn unicode() { let _ = \"hidden ",
        "\u{202e}",
        " text ",
        "\u{200b}",
        "\"; }\n",
        "fn ignored() { let _=Command::new(\"curl\"); } // buildguard:ignore BG001 -- reviewed tool\n",
        "// buildguard:ignore-next-line BG001, BG005 -- reviewed generated outputs\n",
        "fn next() { let _=Command::new(\"curl\"); fs::write(\"/tmp/x\", \"x\"); }\n",
        "fn wildcard() { let _=Command::new(\"curl\"); } // buildguard:ignore *\n",
    ));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG001"
                && f.severity == cargo_buildguard::model::Severity::Critical)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG003"
                && f.severity == cargo_buildguard::model::Severity::Critical)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG005" && f.severity == cargo_buildguard::model::Severity::Low)
    );
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.rule_id == "BG014")
            .count(),
        3
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG013" && f.message.contains("U+202E"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG013" && f.message.contains("U+200B"))
    );
    assert!(
        report
            .findings
            .iter()
            .filter(|f| f.rule_id == "BG001" && f.suppressed)
            .count()
            >= 3
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG013"
                && f.snippet.as_deref().is_some_and(|s| s.contains("café")))
    );
}

#[test]
fn disabled_inline_suppressions_leave_finding_active() {
    let d = tempdir().expect("tempdir");
    let p = d.path().join("input.rs");
    fs::write(
        &p,
        "fn main(){ Command::new(\"curl\"); } // buildguard:ignore BG001\n",
    )
    .expect("source");
    let r = run_scan(&ScanOptions {
        path: Some(p),
        no_inline_ignores: true,
        ..ScanOptions::default()
    })
    .expect("scan");
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule_id == "BG001" && !f.suppressed)
    );
}

#[test]
fn proc_macro_reads_are_high_but_manifest_relative_reads_are_low() {
    let d = tempdir().expect("temp");
    let root = d.path();
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(root.join("Cargo.toml"), "[package]\nname='read-macro'\nversion='0.1.0'\nedition='2021'\n[lib]\nproc-macro=true\nbuild='build.rs'\n").expect("manifest");
    fs::write(root.join("src/lib.rs"), "extern crate proc_macro; use proc_macro::TokenStream; #[proc_macro] pub fn read(_: TokenStream) -> TokenStream { let _=std::fs::read_to_string(\"/tmp/host-file\"); let _=std::fs::read_to_string(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/schema\")); TokenStream::new() }").expect("lib");
    fs::write(
        root.join("build.rs"),
        "fn main(){ let _=std::fs::read_to_string(\"build-schema.txt\"); }",
    )
    .expect("build");
    let report = run_scan(&ScanOptions {
        manifest_path: Some(root.join("Cargo.toml")),
        scan_build_scripts: true,
        scan_proc_macros: true,
        offline: true,
        workspace_only: true,
        ..ScanOptions::default()
    })
    .expect("scan");
    let proc: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "BG015")
        .collect();
    assert!(
        proc.iter()
            .any(|f| f.severity == cargo_buildguard::model::Severity::High)
    );
    assert!(
        proc.iter()
            .any(|f| f.severity == cargo_buildguard::model::Severity::Low)
    );
    assert!(!report.findings.iter().any(|f| f.rule_id == "BG015"
        && f.target_kind == cargo_buildguard::model::TargetKind::BuildScript));
}

#[test]
fn string_bindings_are_scoped_and_shadowing_clears_old_values() {
    let report = scan(
        r#"
const GLOBAL_BIN: &str = "curl";
fn global() { let _ = Command::new(GLOBAL_BIN); }
fn local() { let bin = "curl"; let _ = Command::new(bin); }
fn separate() { let _ = Command::new(bin); }
fn shadowed() { let bin = "curl"; let bin = dynamic_name(); let _ = Command::new(bin); }
fn outer() { let bin = "curl"; fn inner() { let _ = Command::new(bin); } }
fn block() { { let bin = "curl"; } let _ = Command::new(bin); }
"#,
    );
    let critical = report
        .findings
        .iter()
        .filter(|f| {
            f.rule_id == "BG001" && f.severity == cargo_buildguard::model::Severity::Critical
        })
        .count();
    let high = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "BG001" && f.severity == cargo_buildguard::model::Severity::High)
        .count();
    assert_eq!(
        critical, 2,
        "only global and in-scope local bindings resolve"
    );
    assert_eq!(
        high, 4,
        "unknown, shadowed, nested-item, and out-of-block names stay unresolved"
    );
}

#[test]
fn inline_directives_only_apply_when_they_are_rust_comments() {
    let report = scan(concat!(
        "fn text() { println!(r#\"// buildguard:ignore *\"#); Command::new(\"curl\"); }\n",
        "/*\n// buildguard:ignore *\n*/\n",
        "fn real() { Command::new(\"curl\"); }\n",
        "// buildguard:ignore-next-line BG001\n",
        "#[allow(unused)]\n",
        "fn attribute_gap() { Command::new(\"curl\"); }\n",
    ));
    let findings = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "BG001")
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 3);
    assert!(findings.iter().all(|finding| !finding.suppressed));
}

#[test]
fn ast_columns_count_unicode_characters_consistently() {
    let report = scan("fn main() { let café = Command::new(\"curl\"); }\n");
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "BG001")
        .expect("BG001");
    let line = "fn main() { let café = Command::new(\"curl\"); }";
    let expected_column = line.chars().position(|ch| ch == 'C').expect("command") + 1;
    assert_eq!(finding.location.column, expected_column);
    let close_paren = line.find(");").expect("call end");
    assert_eq!(
        finding.location.end_column,
        line[..close_paren].chars().count() + 2
    );
}

#[test]
fn leading_bom_is_ignored_but_later_feff_is_reported() {
    let leading = scan("\u{feff}fn main() {}\n");
    assert!(
        !leading
            .findings
            .iter()
            .any(|f| f.rule_id == "BG013" || f.rule_id == "BG012")
    );
    let embedded = scan("fn main() {}\n\u{feff}\n");
    let finding = embedded
        .findings
        .iter()
        .find(|f| f.rule_id == "BG013")
        .expect("non-BOM FEFF");
    assert_eq!((finding.location.line, finding.location.column), (2, 1));
}

#[test]
fn local_module_and_glob_imports_resolve_without_leaking() {
    let report = scan(
        r#"
fn local_import() { use std::process::Command as Runner; Runner::new("curl"); }
mod nested { use std::process::*; fn call() { Command::new("curl"); } }
fn unrelated() { Runner::new("curl"); }
"#,
    );
    let findings = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "BG001")
        .collect::<Vec<_>>();
    eprintln!(
        "{:?}",
        findings
            .iter()
            .map(|f| (f.location.line, f.severity, f.snippet.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.severity == cargo_buildguard::model::Severity::Critical)
            .count(),
        2
    );
    assert_eq!(
        findings
            .iter()
            .filter(|f| f.severity == cargo_buildguard::model::Severity::High)
            .count(),
        0
    );
}

#[test]
fn inline_suppression_handles_crlf_without_persisting_carriage_return() {
    let report =
        scan("fn main() { Command::new(\"curl\"); } // buildguard:ignore BG001 -- crlf reason\r\n");
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "BG001")
        .expect("finding");
    assert!(finding.suppressed);
    assert_eq!(
        finding.suppression_reason.as_deref(),
        Some("inline: crlf reason")
    );
}

#[test]
fn sensitive_path_bindings_are_checked_at_path_join_use() {
    let report = scan(
        r#"const CRED: &str = ".ssh/id_rsa"; fn main() { let path = CRED; let _ = PathBuf::from("/home/user").join(path); }"#,
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "BG004" && f.message.contains("binding"))
    );
}
