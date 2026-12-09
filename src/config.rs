//! Configuration parsing and starter configuration.
use crate::model::Severity;
use serde::{Deserialize, Deserializer};
use std::{fs, path::Path};
use thiserror::Error;
/// Buildguard configuration.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Policy settings.
    pub policy: Policy,
    /// Allow rules.
    #[serde(default)]
    pub allow: Vec<AllowRule>,
}
/// Scan and failure policy.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Minimum failure severity.
    #[serde(default = "default_fail_on", deserialize_with = "deserialize_fail_on")]
    pub fail_on: Option<Severity>,
    /// Minimum displayed severity.
    pub min_severity: Severity,
    /// Include workspace packages.
    pub scan_workspace: bool,
    /// Include dependencies.
    pub scan_dependencies: bool,
    /// Scan proc-macro crates.
    pub scan_proc_macros: bool,
    /// Scan build scripts.
    pub scan_build_scripts: bool,
    /// Disabled rule identifiers.
    pub disabled_rules: Vec<String>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            fail_on: Some(Severity::High),
            min_severity: Severity::Low,
            scan_workspace: true,
            scan_dependencies: false,
            scan_proc_macros: true,
            scan_build_scripts: true,
            disabled_rules: Vec::new(),
        }
    }
}
fn deserialize_fail_on<'de, D>(deserializer: D) -> Result<Option<Severity>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.eq_ignore_ascii_case("none") {
        Ok(None)
    } else {
        value.parse().map(Some).map_err(serde::de::Error::custom)
    }
}
fn default_fail_on() -> Option<Severity> {
    Some(Severity::High)
}
/// A crate/rule allowlist entry.
#[derive(Clone, Debug, Deserialize)]
pub struct AllowRule {
    /// Crate glob.
    #[serde(rename = "crate")]
    pub crate_pattern: String,
    /// Optional version pattern.
    pub version: Option<String>,
    /// Rule IDs, or `*`.
    #[serde(default)]
    pub rules: Vec<String>,
    /// Optional path glob.
    pub path: Option<String>,
    /// Reason for suppression.
    pub reason: String,
}
/// Configuration I/O or syntax error.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Could not read file.
    #[error("cannot read config {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// Invalid TOML.
    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
    /// An allowlist glob has invalid syntax.
    #[error("invalid allowlist glob {pattern:?}: {message}")]
    InvalidGlob { pattern: String, message: String },
    /// A policy refers to a rule ID not supported by this version.
    #[error("unknown rule ID in configuration: {0}")]
    UnknownRule(String),
}
/// Read and parse a configuration file.
pub fn load_config(path: &Path) -> Result<Config, ConfigError> {
    let s = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let config: Config = toml::from_str(&s)?;
    validate_config(&config)?;
    Ok(config)
}

fn validate_config(config: &Config) -> Result<(), ConfigError> {
    for allow in &config.allow {
        validate_glob(&allow.crate_pattern)?;
        if let Some(version) = &allow.version {
            validate_glob(version)?;
        }
        if let Some(path) = &allow.path {
            validate_glob(path)?;
        }
        for rule in &allow.rules {
            if rule != "*"
                && !crate::rules::RULES
                    .iter()
                    .any(|known| known.id.eq_ignore_ascii_case(rule))
            {
                return Err(ConfigError::UnknownRule(rule.clone()));
            }
        }
    }
    for rule in &config.policy.disabled_rules {
        if !crate::rules::RULES
            .iter()
            .any(|known| known.id.eq_ignore_ascii_case(rule))
        {
            return Err(ConfigError::UnknownRule(rule.clone()));
        }
    }
    Ok(())
}

fn validate_glob(pattern: &str) -> Result<(), ConfigError> {
    globset::Glob::new(pattern)
        .map(|_| ())
        .map_err(|error| ConfigError::InvalidGlob {
            pattern: pattern.into(),
            message: error.to_string(),
        })
}
/// Return a commented starter configuration.
pub fn starter_config_toml() -> String {
    r#"# cargo-buildguard policy configuration
[policy]
fail_on = "high"
min_severity = "low"
scan_workspace = true
scan_dependencies = false
scan_proc_macros = true
scan_build_scripts = true
disabled_rules = []

# [[allow]]
# crate = "trusted-*"
# rules = ["BG005"]
# reason = "Reviewed generated output write"
"#
    .to_string()
}
