//! Versioned JSON baseline support.
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use thiserror::Error;
/// One baseline suppression entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaselineEntry {
    /// Finding fingerprint.
    pub fingerprint: String,
    /// Rule ID.
    pub rule_id: String,
    /// Package name.
    pub crate_name: String,
    /// Relative file path.
    pub file: String,
}
/// A versioned collection of finding fingerprints.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Baseline {
    /// Schema version.
    pub schema_version: String,
    /// Entries.
    pub entries: Vec<BaselineEntry>,
}
/// Baseline read/write or parse error.
#[derive(Debug, Error)]
pub enum BaselineError {
    /// File operation failed.
    #[error("baseline I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON is invalid.
    #[error("invalid baseline: {0}")]
    Json(#[from] serde_json::Error),
}
impl Baseline {
    /// Read a baseline from disk.
    pub fn read(path: &Path) -> Result<Self, BaselineError> {
        Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
    }
    /// Write sorted baseline entries.
    pub fn write(&self, path: &Path) -> Result<(), BaselineError> {
        let mut b = self.clone();
        b.entries.sort_by(|a, c| a.fingerprint.cmp(&c.fingerprint));
        fs::write(path, serde_json::to_vec_pretty(&b)?)?;
        Ok(())
    }
}
