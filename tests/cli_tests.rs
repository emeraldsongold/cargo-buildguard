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
