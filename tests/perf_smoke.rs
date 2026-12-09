use cargo_buildguard::{analyzer::analyze_file, model::TargetKind};
use std::{fs, time::Instant};
use tempfile::tempdir;

#[test]
#[ignore = "manual performance smoke test"]
fn reports_parse_and_analysis_time_for_one_hundred_files() {
    let dir = tempdir().unwrap();
    let source = "pub fn generated() { let text = \"plain build helper\"; let _ = text; }\n";
    let files = (0..100)
        .map(|index| {
            let path = dir.path().join(format!("module_{index}.rs"));
            fs::write(&path, source).unwrap();
            path
        })
        .collect::<Vec<_>>();
    let start = Instant::now();
    for path in &files {
        let _ = analyze_file(path, "synthetic", "0.1.0", TargetKind::StandaloneFile);
    }
    let elapsed = start.elapsed();
    println!(
        "parse+analyze total_ms={} ms_per_file={:.3} files={}",
        elapsed.as_millis(),
        elapsed.as_secs_f64() * 1000.0 / files.len() as f64,
        files.len()
    );
}
