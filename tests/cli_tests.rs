use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use tempfile::tempdir;

fn bin() -> Command {
    Command::cargo_bin("cargo-buildguard").expect("binary")
}
#[test]
fn path_formats_and_subcommand_invocation() {
    let d = tempdir().expect("temp");
    let p = d.path().join("bad.rs");
    fs::write(&p, "fn main(){std::process::Command::new(\"curl\");}").expect("write");
    bin()
        .arg("--path")
        .arg(&p)
        .arg("--fail-on")
        .arg("none")
        .assert()
        .success();
    bin()
        .arg("buildguard")
        .arg("--path")
        .arg(&p)
        .arg("--fail-on")
        .arg("none")
        .assert()
        .success();
    let out = bin()
        .arg("--path")
        .arg(&p)
        .arg("--format")
        .arg("json")
        .arg("--fail-on")
        .arg("none")
        .output()
        .expect("run");
    let v: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(v["schema_version"], "1.0");
    assert!(!v["findings"].as_array().expect("findings").is_empty());
    let out = bin()
        .arg("--path")
        .arg(&p)
        .arg("--format")
        .arg("sarif")
        .arg("--fail-on")
        .arg("none")
        .output()
        .expect("run");
    let v: Value = serde_json::from_slice(&out.stdout).expect("sarif");
    assert_eq!(v["version"], "2.1.0");
    assert!(
        !v["runs"][0]["results"]
            .as_array()
            .expect("results")
            .is_empty()
    );
}
#[test]
fn exit_codes_and_rules() {
    let d = tempdir().expect("temp");
    let p = d.path().join("ok.rs");
    fs::write(&p, "fn main() {}").expect("write");
    bin().arg("--path").arg(&p).assert().success();
    bin()
        .arg("--path")
        .arg(&p)
        .arg("--list-rules")
        .assert()
        .success()
        .stdout(predicates::str::contains("BG001"))
        .stdout(predicates::str::contains("BG012"));
    let bad_config = d.path().join("invalid.toml");
    fs::write(&bad_config, "not valid = [").expect("invalid config");
    bin()
        .arg("--path")
        .arg(&p)
        .arg("--config")
        .arg(&bad_config)
        .assert()
        .code(2);
    bin()
        .arg("--path")
        .arg(d.path().join("missing.rs"))
        .assert()
        .code(2);
    let bad = d.path().join("bad.rs");
    fs::write(&bad, "fn main(){std::process::Command::new(\"curl\");}").expect("write");
    bin().arg("--path").arg(&bad).assert().code(1);
}
#[test]
fn init_config_writes_parseable_file() {
    let d = tempdir().expect("temp");
    bin()
        .current_dir(d.path())
        .arg("--init-config")
        .assert()
        .success();
    let s = fs::read_to_string(d.path().join("buildguard.toml")).expect("config");
    assert!(toml::from_str::<cargo_buildguard::config::Config>(&s).is_ok());
}
#[test]
fn offline_cargo_metadata_workspace() {
    let d = tempdir().expect("temp");
    let root = d.path();
    fs::create_dir_all(root.join("app/src")).expect("dirs");
    fs::create_dir_all(root.join("dep/src")).expect("dirs");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers=['app','dep']\nresolver='2'\n",
    )
    .expect("root");
    fs::write(root.join("app/Cargo.toml"),"[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='../dep'}\n").expect("app");
    fs::write(root.join("app/src/lib.rs"), "").expect("lib");
    fs::write(
        root.join("dep/Cargo.toml"),
        "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\nbuild='build.rs'\n",
    )
    .expect("dep");
    fs::write(
        root.join("dep/build.rs"),
        "fn main(){std::process::Command::new(\"curl\");}",
    )
    .expect("build");
    fs::write(root.join("dep/src/lib.rs"), "pub fn x(){}").expect("lib");
    let o = bin()
        .current_dir(root)
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .arg("--offline")
        .arg("--format")
        .arg("json")
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&o.stdout).expect("json");
    assert!(
        v["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| f["rule_id"] == "BG001")
    );
}

#[test]
fn github_markdown_and_explain_formats() {
    let d = tempdir().expect("temp");
    let p = d.path().join("bad.rs");
    fs::write(
        &p,
        "fn main(){ Command::new(\"curl\"); } // trouble % line\n",
    )
    .expect("source");
    bin()
        .arg("--path")
        .arg(&p)
        .arg("--format")
        .arg("github")
        .arg("--fail-on")
        .arg("none")
        .assert()
        .success()
        .stdout(predicates::str::contains("::error file=bad.rs,line=1,col="));
    bin()
        .arg("--path")
        .arg(&p)
        .arg("--format")
        .arg("markdown")
        .arg("--fail-on")
        .arg("none")
        .assert()
        .success()
        .stdout(predicates::str::contains(
            "| Severity | Rule | Crate | Location | Message |",
        ));
    bin()
        .arg("--explain")
        .arg("BG001")
        .assert()
        .success()
        .stdout(predicates::str::contains("Default severity: high"));
    bin().arg("--explain").arg("bg013").assert().success();
    bin().arg("--explain").arg("BG999").assert().code(2);
}

#[test]
fn lockfile_delta_filters_unchanged_and_scans_changed_packages() {
    let d = tempdir().expect("temp");
    let root = d.path();
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='delta-app'\nversion='1.0.0'\nedition='2021'\nbuild='build.rs'\n[workspace]\nmembers=['new-dep']\nresolver='2'\n",
    )
    .expect("manifest");
    fs::write(
        root.join("build.rs"),
        "fn main(){ Command::new(\"curl\"); }",
    )
    .expect("build");
    fs::write(root.join("src/lib.rs"), "").expect("lib");
    fs::create_dir_all(root.join("new-dep/src")).expect("new dep src");
    fs::write(
        root.join("new-dep/Cargo.toml"),
        "[package]\nname='new-dep'\nversion='0.1.0'\nedition='2021'\nbuild='build.rs'\n",
    )
    .expect("new dep manifest");
    fs::write(root.join("new-dep/src/lib.rs"), "").expect("new dep lib");
    fs::write(
        root.join("new-dep/build.rs"),
        "fn main(){ Command::new(\"curl\"); }",
    )
    .expect("new dep build");
    fs::write(
        root.join("Cargo.lock"),
        "version=3\n[[package]]\nname='delta-app'\nversion='1.0.0'\n[[package]]\nname='new-dep'\nversion='0.1.0'\n",
    )
    .expect("lock");
    let old = root.join("old.lock");
    fs::write(
        &old,
        "version=3\n[[package]]\nname='delta-app'\nversion='1.0.0'\n[[package]]\nname='new-dep'\nversion='0.1.0'\n",
    )
    .expect("old lock");
    let unchanged = bin()
        .current_dir(root)
        .arg("--offline")
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .arg("--diff-lockfile")
        .arg(&old)
        .arg("--format")
        .arg("json")
        .arg("--fail-on")
        .arg("none")
        .output()
        .expect("run");
    let v: Value = serde_json::from_slice(&unchanged.stdout).expect("json");
    assert!(
        !v["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| f["rule_id"] == "BG001")
    );
    fs::write(
        &old,
        "version=3\n[[package]]\nname='delta-app'\nversion='0.9.0'\n",
    )
    .expect("old changed lock");
    let changed = bin()
        .current_dir(root)
        .arg("--offline")
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .arg("--diff-lockfile")
        .arg(&old)
        .arg("--format")
        .arg("json")
        .arg("--fail-on")
        .arg("none")
        .output()
        .expect("run");
    let v: Value = serde_json::from_slice(&changed.stdout).expect("json");
    let findings = v["findings"].as_array().expect("findings");
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "BG001" && f["crate_name"] == "delta-app")
    );
    assert!(
        findings
            .iter()
            .any(|f| f["rule_id"] == "BG001" && f["crate_name"] == "new-dep")
    );
}

#[test]
fn git_ref_lockfile_delta_uses_local_git_history() {
    use std::process::Command as Process;
    let d = tempdir().expect("temp");
    let root = d.path();
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='git-delta-app'\nversion='1.0.0'\nedition='2021'\nbuild='build.rs'\n",
    )
    .expect("manifest");
    fs::write(
        root.join("build.rs"),
        "fn main(){ Command::new(\"curl\"); }",
    )
    .expect("build");
    fs::write(root.join("src/lib.rs"), "").expect("lib");
    fs::write(
        root.join("Cargo.lock"),
        "version=3\n[[package]]\nname='git-delta-app'\nversion='0.9.0'\n",
    )
    .expect("old lock");
    let git = |args: &[&str]| {
        let output = Process::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .expect("git");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.invalid"]);
    git(&["config", "user.name", "Buildguard Test"]);
    git(&["add", "Cargo.lock", "Cargo.toml", "build.rs", "src/lib.rs"]);
    git(&["commit", "-qm", "base"]);
    fs::write(
        root.join("Cargo.lock"),
        "version=3\n[[package]]\nname='git-delta-app'\nversion='1.0.0'\n",
    )
    .expect("new lock");
    git(&["add", "Cargo.lock"]);
    git(&["commit", "-qm", "lock change"]);
    let output = bin()
        .current_dir(root)
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .arg("--offline")
        .arg("--diff-git")
        .arg("HEAD~1")
        .arg("--format")
        .arg("json")
        .arg("--fail-on")
        .arg("none")
        .output()
        .expect("run");
    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert!(
        report["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|f| f["rule_id"] == "BG001")
    );
    assert!(report["diff_filter"].as_str().is_some());
}
