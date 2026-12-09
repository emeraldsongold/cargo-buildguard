use assert_cmd::Command;
use serde_json::Value;
use std::{fs, path::Path};
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("cargo-buildguard").expect("binary")
}
fn project(root: &Path, build: &str) {
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(root.join("build.rs"), build).unwrap();
}
fn json_output(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn output_path_writes_report_and_leaves_stdout_empty() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    let report = d.path().join("report.json");
    let out = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--output")
        .arg(&report)
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert!(out.stdout.is_empty());
    assert!(serde_json::from_slice::<Value>(&fs::read(report).unwrap()).is_ok());
}
#[test]
fn locked_metadata_flag_accepts_existing_lockfile() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--locked")
        .arg("--offline")
        .assert()
        .success();
}
#[test]
fn workspace_only_selects_fixture_workspace_package() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    let out = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--workspace-only")
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert_eq!(
        json_output(&out)["scanned_packages"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
#[test]
fn deps_only_selects_no_packages_without_dependencies() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    let out = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--deps-only")
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert!(
        json_output(&out)["scanned_packages"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn no_build_scripts_skips_build_script_targets() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){std::process::Command::new(\"curl\");}");
    let out = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--no-build-scripts")
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert!(json_output(&out)["findings"].as_array().unwrap().is_empty());
}
#[test]
fn no_proc_macros_flag_is_accepted() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--no-proc-macros")
        .arg("--offline")
        .assert()
        .success();
}
#[test]
fn no_proc_macros_excludes_proc_macro_source_findings() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    fs::write(
        d.path().join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='0.1.0'\nedition='2024'\n[lib]\nproc-macro=true\n",
    )
    .unwrap();
    fs::write(
        d.path().join("src/lib.rs"),
        "extern crate proc_macro; use proc_macro::TokenStream; #[proc_macro] pub fn bad(_:TokenStream)->TokenStream { std::process::Command::new(\"curl\"); TokenStream::new() }",
    ).unwrap();
    let scanned = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--format")
        .arg("json")
        .arg("--fail-on")
        .arg("none")
        .output()
        .unwrap();
    assert!(
        json_output(&scanned)["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "BG001")
    );
    let skipped = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--no-proc-macros")
        .arg("--format")
        .arg("json")
        .arg("--fail-on")
        .arg("none")
        .output()
        .unwrap();
    assert!(
        json_output(&skipped)["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn write_baseline_suppresses_recorded_findings_on_followup() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){std::process::Command::new(\"curl\");}");
    let baseline = d.path().join("baseline.json");
    let first = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--write-baseline")
        .arg(&baseline)
        .arg("--fail-on")
        .arg("none")
        .assert()
        .success();
    drop(first);
    let out = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--baseline")
        .arg(&baseline)
        .arg("--format")
        .arg("json")
        .arg("--fail-on")
        .arg("none")
        .output()
        .unwrap();
    assert!(
        json_output(&out)["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["suppressed"] == true)
    );
}
#[test]
fn min_severity_filters_low_findings() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    let out = bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--min-severity")
        .arg("high")
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert!(json_output(&out)["findings"].as_array().unwrap().is_empty());
}
#[test]
fn color_always_emits_ansi_and_never_does_not() {
    let d = tempdir().unwrap();
    let path = d.path().join("bad.rs");
    fs::write(&path, "fn main(){std::process::Command::new(\"curl\");}").unwrap();
    let always = bin()
        .arg("--path")
        .arg(&path)
        .arg("--color")
        .arg("always")
        .arg("--fail-on")
        .arg("none")
        .output()
        .unwrap();
    let never = bin()
        .arg("--path")
        .arg(&path)
        .arg("--color")
        .arg("never")
        .arg("--fail-on")
        .arg("none")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&always.stdout).contains("\x1b["));
    assert!(!String::from_utf8_lossy(&never.stdout).contains("\x1b["));
}
#[test]
fn conflicting_diff_modes_are_rejected() {
    let d = tempdir().unwrap();
    project(d.path(), "fn main(){}");
    bin()
        .arg("--manifest-path")
        .arg(d.path().join("Cargo.toml"))
        .arg("--diff-lockfile")
        .arg(d.path().join("Cargo.lock"))
        .arg("--diff-git")
        .arg("HEAD")
        .assert()
        .code(2);
}
