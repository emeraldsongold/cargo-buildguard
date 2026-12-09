use cargo_buildguard::{analyzer::analyze_source_with_suppressions, model::TargetKind};
use std::{fs, path::Path};
use tempfile::tempdir;

fn analyze(source: &str) {
    let _ = analyze_source_with_suppressions(
        source,
        Path::new("stress.rs"),
        "stress",
        "0.1.0",
        TargetKind::BuildScript,
        true,
    );
}

#[test]
fn malformed_and_non_ascii_source_does_not_panic() {
    analyze("fn main( { let x = '🦀'; // \u{202e}\n");
}
#[test]
fn deeply_nested_blocks_and_macros_do_not_panic() {
    let nested = format!("{}0{}", "fn main(){".repeat(32), "}".repeat(32));
    analyze(&nested);
}

#[test]
fn eighty_nested_blocks_are_parsed_and_analysis_is_depth_limited() {
    let nested = format!("fn main(){{{}0{}}}", "{".repeat(80), "}".repeat(80));
    let findings = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            analyze_source_with_suppressions(
                &nested,
                Path::new("stress.rs"),
                "stress",
                "0.1.0",
                TargetKind::BuildScript,
                true,
            )
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(findings.iter().any(|finding| finding.rule_id == "BG012"));
}
#[test]
fn empty_source_does_not_panic() {
    analyze("");
}
#[test]
fn oversized_source_file_is_skipped_without_panicking() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("large.rs");
    let file = fs::File::create(&path).unwrap();
    file.set_len(10 * 1024 * 1024 + 1).unwrap();
    let findings = cargo_buildguard::analyzer::analyze_file(
        &path,
        "stress",
        "0.1.0",
        TargetKind::StandaloneFile,
    );
    assert!(findings.iter().any(|f| f.rule_id == "BG012"));
}
