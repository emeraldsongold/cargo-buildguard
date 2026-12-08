//! Manifest dependency risk analysis.
use crate::model::{Finding, Location, Severity, TargetKind, compute_fingerprint};
use std::{fs, path::Path};
/// Analyze build dependencies and proc-macro runtime dependencies.
pub fn analyze_manifest(
    path: &Path,
    crate_name: &str,
    version: &str,
    proc_macro: bool,
) -> Vec<Finding> {
    if fs::metadata(path).is_ok_and(|metadata| metadata.len() > super::MAX_SOURCE_BYTES) {
        return vec![super::large_file_finding(
            path,
            crate_name,
            version,
            TargetKind::Manifest,
        )];
    }
    let Ok(src) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(v) = src.parse::<toml::Value>() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in [
        "build-dependencies",
        if proc_macro { "dependencies" } else { "" },
    ] {
        if section.is_empty() {
            continue;
        }
        if let Some(t) = v.get(section).and_then(toml::Value::as_table) {
            for (name, _) in t {
                let n = name.to_ascii_lowercase();
                let sev = if [
                    "reqwest",
                    "ureq",
                    "hyper",
                    "curl",
                    "surf",
                    "isahc",
                    "minreq",
                    "attohttpc",
                    "tokio",
                    "async-std",
                    "libloading",
                    "whoami",
                    "sysinfo",
                    "dirs",
                    "home",
                ]
                .contains(&n.as_str())
                {
                    Some(Severity::High)
                } else if ["base64", "hex", "aes", "chacha20", "aes-gcm"].contains(&n.as_str()) {
                    Some(Severity::Medium)
                } else {
                    None
                };
                if let Some(severity) = sev {
                    let rule = "BG011";
                    let msg = format!(
                        "{section} dependency `{name}` has capabilities that can support build-time staging"
                    );
                    out.push(Finding{rule_id:rule.into(),slug:"risky-build-dependency".into(),severity,crate_name:crate_name.into(),crate_version:version.into(),target_kind:TargetKind::Manifest,location:Location{file:path.to_path_buf(),line:1,column:1,end_line:1,end_column:1},snippet:Some(name.clone()),rationale:"Network, execution, system discovery, or payload handling dependencies increase supply-chain impact".into(),fingerprint:compute_fingerprint(crate_name,rule,&path.display().to_string(),&format!("{section}:{name}")),message:msg,suppressed:false,suppression_reason:None})
                }
            }
        }
    }
    out
}
