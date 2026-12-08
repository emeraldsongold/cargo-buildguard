//! Authoritative registry of built-in security rules.
use crate::model::Severity;
/// Metadata describing a detection rule.
#[derive(Clone, Copy, Debug)]
pub struct RuleMeta {
    /// Stable identifier.
    pub id: &'static str,
    /// Short slug.
    pub slug: &'static str,
    /// Rule name.
    pub name: &'static str,
    /// Default severity.
    pub default_severity: Severity,
    /// Explanation.
    pub description: &'static str,
    /// Documentation URL.
    pub help_uri: &'static str,
}
/// All built-in rules in identifier order.
pub const RULES: [RuleMeta; 15] = [
    RuleMeta {
        id: "BG001",
        slug: "process-execution",
        name: "Process execution",
        default_severity: Severity::High,
        description: "Runs external programs from build-time code.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG002",
        slug: "network-access",
        name: "Network access",
        default_severity: Severity::Critical,
        description: "Uses network APIs during build-time code.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG003",
        slug: "sensitive-env-access",
        name: "Sensitive environment access",
        default_severity: Severity::High,
        description: "Reads potentially sensitive environment values.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG004",
        slug: "sensitive-path-access",
        name: "Sensitive path access",
        default_severity: Severity::Critical,
        description: "References sensitive user or system files.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG005",
        slug: "filesystem-write",
        name: "Filesystem write",
        default_severity: Severity::High,
        description: "Writes or modifies filesystem content.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG006",
        slug: "dynamic-library-loading",
        name: "Dynamic library loading",
        default_severity: Severity::High,
        description: "Loads dynamic libraries at build time.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG007",
        slug: "unsafe-or-ffi",
        name: "Unsafe or FFI",
        default_severity: Severity::Medium,
        description: "Uses unsafe code, assembly, or foreign interfaces.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG008",
        slug: "obfuscated-payload",
        name: "Obfuscated payload",
        default_severity: Severity::High,
        description: "Contains likely encoded or opaque payload data.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG009",
        slug: "path-traversal-include",
        name: "Path traversal include",
        default_severity: Severity::High,
        description: "Includes source outside the expected tree.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG010",
        slug: "rustc-flag-injection",
        name: "Rustc flag injection",
        default_severity: Severity::Medium,
        description: "Emits Cargo directives that alter rustc behavior.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG011",
        slug: "risky-build-dependency",
        name: "Risky build dependency",
        default_severity: Severity::Medium,
        description: "Uses dependencies with capabilities often associated with staging.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG012",
        slug: "parse-error",
        name: "Unparseable source",
        default_severity: Severity::Low,
        description: "Could not parse source as Rust syntax.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG013",
        slug: "trojan-source-unicode",
        name: "Trojan source Unicode",
        default_severity: Severity::Critical,
        description: "Detects bidirectional controls and suspicious invisible formatting characters.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG014",
        slug: "raw-syscall-or-memory-exec",
        name: "Raw syscall or executable memory",
        default_severity: Severity::Critical,
        description: "Detects syscall and executable-memory primitives used by fileless loaders.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
    RuleMeta {
        id: "BG015",
        slug: "proc-macro-file-read",
        name: "Proc-macro file read",
        default_severity: Severity::High,
        description: "Detects filesystem reads performed by proc macros during builds and IDE indexing.",
        help_uri: "https://github.com/emeraldsongold/cargo-buildguard#rule-catalog",
    },
];
