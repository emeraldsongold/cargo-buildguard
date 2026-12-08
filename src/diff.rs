//! Lockfile package delta support.
use crate::ScanOptions;
use std::{collections::HashSet, path::Path, process::Command};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DiffError {
    #[error("cannot read lockfile {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot parse lockfile {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("git show {reference}:Cargo.lock failed: {message}")]
    Git { reference: String, message: String },
    #[error("--diff-lockfile and --diff-git cannot be used together")]
    ConflictingModes,
}

pub fn read_packages(path: &Path) -> Result<HashSet<(String, String)>, DiffError> {
    let text = std::fs::read_to_string(path).map_err(|source| DiffError::Read {
        path: path.display().to_string(),
        source,
    })?;
    parse_packages(&text, &path.display().to_string())
}
fn parse_packages(text: &str, path: &str) -> Result<HashSet<(String, String)>, DiffError> {
    let value: toml::Value = toml::from_str(text).map_err(|source| DiffError::Parse {
        path: path.into(),
        source,
    })?;
    Ok(value
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            Some((
                p.get("name")?.as_str()?.to_owned(),
                p.get("version")?.as_str()?.to_owned(),
            ))
        })
        .collect())
}
pub fn previous_packages(
    options: &ScanOptions,
    manifest: Option<&Path>,
) -> Result<HashSet<(String, String)>, DiffError> {
    if options.diff_lockfile.is_some() && options.diff_git.is_some() {
        return Err(DiffError::ConflictingModes);
    }
    if let Some(path) = &options.diff_lockfile {
        return read_packages(path);
    }
    let reference = options.diff_git.as_deref().unwrap_or("");
    let manifest_dir = manifest.and_then(Path::parent).unwrap_or(Path::new("."));
    let root_output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(manifest_dir)
        .output()
        .map_err(|e| DiffError::Git {
            reference: reference.into(),
            message: e.to_string(),
        })?;
    if !root_output.status.success() {
        return Err(DiffError::Git {
            reference: reference.into(),
            message: String::from_utf8_lossy(&root_output.stderr)
                .trim()
                .to_owned(),
        });
    }
    let repo_root = String::from_utf8_lossy(&root_output.stdout)
        .trim()
        .to_owned();
    let output = Command::new("git")
        .arg("show")
        .arg(format!("{reference}:Cargo.lock"))
        .current_dir(repo_root)
        .output()
        .map_err(|e| DiffError::Git {
            reference: reference.into(),
            message: e.to_string(),
        })?;
    if !output.status.success() {
        return Err(DiffError::Git {
            reference: reference.into(),
            message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    parse_packages(
        &String::from_utf8_lossy(&output.stdout),
        &format!("{reference}:Cargo.lock"),
    )
}
