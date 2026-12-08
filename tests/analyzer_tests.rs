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
