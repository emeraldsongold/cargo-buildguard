use cargo_buildguard::{Config, Severity};
use std::{fs, path::Path};
use tempfile::tempdir;

fn load(contents: &str) -> Result<Config, cargo_buildguard::config::ConfigError> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("buildguard.toml");
    fs::write(&path, contents).unwrap();
    cargo_buildguard::config::load_config(Path::new(&path))
}

#[test]
fn config_defaults_keep_workspace_scanning_enabled() {
    let c = Config::default();
    assert!(c.policy.scan_workspace);
    assert!(!c.policy.scan_dependencies);
}
#[test]
fn config_parses_exact_crate_allow_rule() {
    let c = load("[[allow]]\ncrate='serde'\nreason='reviewed'\n").unwrap();
    assert_eq!(c.allow[0].crate_pattern, "serde");
}
#[test]
fn config_parses_star_glob_allow_rule() {
    let c = load("[[allow]]\ncrate='serde-*'\nreason='reviewed'\n").unwrap();
    assert_eq!(c.allow[0].crate_pattern, "serde-*");
}
#[test]
fn config_parses_double_star_path_glob() {
    let c = load("[[allow]]\ncrate='*'\npath='src/**/*.rs'\nreason='reviewed'\n").unwrap();
    assert_eq!(c.allow[0].path.as_deref(), Some("src/**/*.rs"));
}
#[test]
fn config_parses_exact_version() {
    let c = load("[[allow]]\ncrate='serde'\nversion='1.0.0'\nreason='reviewed'\n").unwrap();
    assert_eq!(c.allow[0].version.as_deref(), Some("1.0.0"));
}
#[test]
fn config_parses_semver_style_version_glob() {
    let c = load("[[allow]]\ncrate='serde'\nversion='1.*'\nreason='reviewed'\n").unwrap();
    assert_eq!(c.allow[0].version.as_deref(), Some("1.*"));
}
#[test]
fn config_parses_multiple_rule_ids() {
    let c = load("[[allow]]\ncrate='serde'\nrules=['BG001','BG005']\nreason='reviewed'\n").unwrap();
    assert_eq!(c.allow[0].rules, ["BG001", "BG005"]);
}
#[test]
fn config_parses_disabled_rules() {
    let c = load("[policy]\ndisabled_rules=['BG002','BG003']\n").unwrap();
    assert_eq!(c.policy.disabled_rules.len(), 2);
}
#[test]
fn config_accepts_none_fail_threshold() {
    let c = load("[policy]\nfail_on='none'\n").unwrap();
    assert_eq!(c.policy.fail_on, None);
}
#[test]
fn config_parses_severity_case_insensitively() {
    assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
}
#[test]
fn config_rejects_malformed_toml() {
    assert!(load("[policy\nfail_on='high'").is_err());
}
#[test]
fn config_rejects_unknown_policy_fields_with_wrong_type() {
    assert!(load("[policy]\nscan_workspace='yes'\n").is_err());
}
#[test]
fn config_rejects_unknown_severity_value() {
    assert!(load("[policy]\nfail_on='urgent'\n").is_err());
}
#[test]
fn config_rejects_non_array_disabled_rules() {
    assert!(load("[policy]\ndisabled_rules='BG001'\n").is_err());
}
#[test]
fn config_reports_invalid_allow_glob_as_a_structured_error() {
    let error = load("[[allow]]\ncrate='['\nreason='reviewed'\n").unwrap_err();
    assert!(matches!(
        error,
        cargo_buildguard::config::ConfigError::InvalidGlob { .. }
    ));
}
#[test]
fn config_rejects_unknown_disabled_rule_id() {
    let error = load("[policy]\ndisabled_rules=['BG999']\n").unwrap_err();
    assert!(matches!(
        error,
        cargo_buildguard::config::ConfigError::UnknownRule(_)
    ));
}
#[test]
fn config_rejects_unknown_allow_rule_id() {
    let error = load("[[allow]]\ncrate='*'\nrules=['BG999']\nreason='reviewed'\n").unwrap_err();
    assert!(matches!(
        error,
        cargo_buildguard::config::ConfigError::UnknownRule(_)
    ));
}
#[test]
fn config_preserves_explicit_medium_threshold() {
    let c = load("[policy]\nmin_severity='medium'\n").unwrap();
    assert_eq!(c.policy.min_severity, Severity::Medium);
}
