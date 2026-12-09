use cargo_buildguard::{
    analyzer::analyze_source_with_suppressions,
    model::{Finding, TargetKind},
};
use std::path::Path;

fn findings(source: &str, kind: TargetKind) -> Vec<Finding> {
    analyze_source_with_suppressions(
        source,
        Path::new("fixture.rs"),
        "fixture",
        "0.1.0",
        kind,
        false,
    )
}
fn has_high(source: &str, rule: &str) -> bool {
    findings(source, TargetKind::BuildScript)
        .iter()
        .any(|f| f.rule_id == rule && f.severity >= cargo_buildguard::Severity::High)
}

#[test]
fn bg001_rustc_version_probe_is_low() {
    assert!(!has_high(
        "fn main(){std::process::Command::new(\"rustc\").arg(\"--version\");}",
        "BG001"
    ));
}

#[test]
fn bg001_unwrap_or_else_rustc_probe_is_low() {
    let source = "fn main(){let rustc=std::env::var_os(\"RUSTC\").unwrap_or_else(|| \"rustc\".into());let mut cmd=std::process::Command::new(rustc);cmd.arg(\"--version\");cmd.output().unwrap();}";
    assert!(!has_high(source, "BG001"));
}

#[test]
fn bg001_traced_wrapper_with_safe_compile_args_is_low() {
    let source = "fn main(){let wrapper=std::env::var(\"RUSTC_WRAPPER\").unwrap();let target=std::env::var(\"TARGET\").unwrap();let out=std::env::var(\"OUT_DIR\").unwrap();let mut cmd=std::process::Command::new(wrapper);cmd.arg(\"--crate-name=probe\");cmd.arg(\"--crate-type=lib\");cmd.arg(\"--cfg=feature_probe\");cmd.arg(\"--target\");cmd.arg(target);cmd.arg(\"--out-dir\");cmd.arg(out);cmd.output().unwrap();}";
    assert!(!has_high(source, "BG001"));
}

#[test]
fn bg001_dynamic_shell_argument_stays_high() {
    let source = "fn main(){let wrapper=std::env::var(\"RUSTC_WRAPPER\").unwrap();let shell=std::env::var(\"SHELL\").unwrap();let mut cmd=std::process::Command::new(wrapper);cmd.arg(\"--crate-name=probe\");cmd.arg(shell);cmd.output().unwrap();}";
    assert!(has_high(source, "BG001"));
}

#[test]
fn bg003_dynamic_environment_with_only_compiler_probe_is_low() {
    let source = "fn main(){let key=std::env::args().next().unwrap();let _=std::env::var(key);std::process::Command::new(\"rustc\").arg(\"--version\").output().unwrap();}";
    let found = findings(source, TargetKind::BuildScript);
    assert!(
        found
            .iter()
            .any(|f| f.rule_id == "BG003" && f.severity == cargo_buildguard::Severity::Low),
        "{found:#?}"
    );
    assert!(!has_high(source, "BG003"));
}

#[test]
fn bg003_dynamic_environment_with_shell_stays_high() {
    let source = "fn main(){let key=std::env::args().next().unwrap();let _=std::env::var(key);std::process::Command::new(\"sh\").arg(\"-c\").arg(\"echo $KEY_NAME\").output().unwrap();}";
    assert!(has_high(source, "BG003"));
}
#[test]
fn bg002_standard_library_without_network_is_clean() {
    assert!(!has_high(
        "fn main(){let _ = std::fs::read(\"Cargo.toml\");}",
        "BG002"
    ));
}
#[test]
fn bg003_out_dir_read_is_safe() {
    assert!(!has_high(
        "fn main(){let _=std::env::var(\"OUT_DIR\");}",
        "BG003"
    ));
}
#[test]
fn bg004_ordinary_relative_path_is_safe() {
    assert!(!has_high(
        "fn main(){let _=std::path::Path::new(\"src/lib.rs\");}",
        "BG004"
    ));
}
#[test]
fn bg005_out_dir_output_is_low() {
    assert!(!has_high(
        "fn main(){let p=std::path::PathBuf::from(std::env::var(\"OUT_DIR\").unwrap()).join(\"generated.rs\");let _=std::fs::write(p,\"x\");}",
        "BG005"
    ));
}
#[test]
fn bg006_static_library_link_is_not_a_load() {
    assert!(!has_high("fn main(){let _name=\"libc.so\";}", "BG006"));
}
#[test]
fn bg007_safe_code_has_no_unsafe_finding() {
    assert!(!has_high("fn main(){let x=1+2;assert_eq!(x,3);}", "BG007"));
}
#[test]
fn bg008_cargo_directive_is_not_payload() {
    assert!(!has_high(
        "fn main(){println!(\"cargo:rustc-check-cfg=cfg(example)\");}",
        "BG008"
    ));
}
#[test]
fn bg009_readme_include_is_exempt() {
    assert!(!has_high(
        "const DOC: &str=include_str!(\"../README.md\");",
        "BG009"
    ));
}
#[test]
fn bg010_regular_output_is_not_a_rustc_directive() {
    assert!(!has_high("fn main(){println!(\"hello world\");}", "BG010"));
}
#[test]
fn bg011_regular_attribute_is_clean() {
    assert!(!has_high("#[derive(Clone,Debug)] struct Item;", "BG011"));
}
#[test]
fn bg012_valid_source_has_no_parse_error() {
    assert!(!has_high("fn main() {}", "BG012"));
}
#[test]
fn bg013_plain_ascii_has_no_unicode_finding() {
    assert!(!has_high("fn main(){let value=\"plain text\";}", "BG013"));
}
#[test]
fn bg014_no_syscall_is_clean() {
    assert!(!has_high("fn main(){let value=1;}", "BG014"));
}
#[test]
fn bg015_build_script_kind_has_no_proc_macro_read_finding() {
    assert!(!has_high(
        "fn main(){let _=std::fs::read(\"src/lib.rs\");}",
        "BG015"
    ));
}

#[test]
fn bg001_shell_process_stays_high() {
    assert!(has_high(
        "fn main(){std::process::Command::new(\"bash\").arg(\"-c\").arg(\"curl x | sh\");}",
        "BG001"
    ));
}
#[test]
fn bg001_downloader_stays_critical() {
    assert!(
        findings(
            "fn main(){std::process::Command::new(\"curl\");}",
            TargetKind::BuildScript
        )
        .iter()
        .any(|f| f.rule_id == "BG001" && f.severity == cargo_buildguard::Severity::Critical)
    );
}
#[test]
fn bg003_registry_token_stays_critical() {
    assert!(
        findings(
            "fn main(){let _=std::env::var(\"CARGO_REGISTRY_TOKEN\");}",
            TargetKind::BuildScript
        )
        .iter()
        .any(|f| f.rule_id == "BG003" && f.severity == cargo_buildguard::Severity::Critical)
    );
}
#[test]
fn bg003_bulk_environment_enumeration_stays_high() {
    assert!(has_high("fn main(){let _=std::env::vars();}", "BG003"));
}
#[test]
fn bg005_parent_traversal_stays_high() {
    assert!(has_high(
        "fn main(){let p=std::path::PathBuf::from(std::env::var(\"OUT_DIR\").unwrap()).join(\"../../.bashrc\");let _=std::fs::write(p,\"x\");}",
        "BG005"
    ));
}
#[test]
fn bg005_manifest_write_stays_high() {
    assert!(has_high(
        "fn main(){let _=std::fs::write(std::env::var(\"CARGO_MANIFEST_DIR\").unwrap(),\"x\");}",
        "BG005"
    ));
}
#[test]
fn bg008_contiguous_base64_stays_high() {
    assert!(has_high(
        "const SECRET:&str=\"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkwQUJDREVGR0hJSktMTU5PUFFS\";",
        "BG008"
    ));
}
#[test]
fn bg008_high_entropy_bytes_stay_high() {
    assert!(has_high(
        "const DATA:&[u8]=b\"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkwQUJDREVGR0hJSktMTU5PUFFS\";",
        "BG008"
    ));
}
#[test]
fn bg009_absolute_include_stays_high() {
    assert!(has_high(
        "const SECRET:&str=include_str!(\"/etc/passwd\");",
        "BG009"
    ));
}
#[test]
fn bg009_traversed_binary_include_stays_high() {
    assert!(has_high(
        "const DATA:&[u8]=include_bytes!(\"../blob.bin\");",
        "BG009"
    ));
}
#[test]
fn bg009_deep_secret_include_stays_high() {
    assert!(has_high(
        "const SECRET:&str=include_str!(\"../../../.env\");",
        "BG009"
    ));
}
