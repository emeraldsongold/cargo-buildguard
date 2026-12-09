# cargo-buildguard

**Statically inspect Rust `build.rs` scripts, their reachable local modules, and procedural macro crates for supply-chain risks.** Buildguard parses source with `syn` and uses `cargo metadata` to discover targets. It does not compile or execute the scanned build scripts or proc-macro code.

Build scripts and procedural macros run with build-process privileges. They can read credentials, contact the network, launch programs, and modify files before the application runs. Buildguard surfaces suspicious capabilities for review and CI, with contextual downgrades for common benign patterns such as `OUT_DIR` writes and Rust compiler probes.

## Installation and quick start

```sh
cargo install --path .
cargo buildguard
cargo buildguard --manifest-path Cargo.toml --workspace-only --format human
```

For a direct source scan that does not invoke Cargo metadata:

```sh
cargo buildguard --path ./path/to/build.rs
```

For CI, choose a machine-readable format and a failure threshold:

```sh
cargo buildguard --manifest-path Cargo.toml --workspace-only --format sarif \
  --output buildguard.sarif --fail-on high
```

## CLI reference

| Option | Behavior |
| --- | --- |
| `--manifest-path <PATH>` | Select the Cargo manifest; defaults to `./Cargo.toml` for Cargo scans. |
| `--path <PATH>` | Scan one Rust file or a directory directly. Directory scans skip `.git` and `target`; files larger than 10 MiB produce BG012. |
| `--config <PATH>` | Load the named TOML config; otherwise `buildguard.toml` in the current directory is used when present. |
| `--init-config` | Write a starter `buildguard.toml` in the current directory. |
| `--force` | Replace the starter config if it already exists; applies with `--init-config`. |
| `--workspace-only` | Scan workspace packages only. |
| `--deps-only` | Scan non-workspace dependency packages only. |
| `--format <human\|json\|sarif\|github\|markdown>` | Select output format; default is `human`. |
| `--output <PATH>` | Write the report to a file instead of stdout. |
| `--min-severity <critical\|high\|medium\|low>` | Hide findings below this severity; config `policy.min_severity` supplies the default. |
| `--fail-on <critical\|high\|medium\|low\|none>` | Exit 1 when an unsuppressed finding meets the threshold; overrides config. Default: `high`. |
| `--write-baseline <PATH>` | Write active finding fingerprints to a JSON baseline. |
| `--baseline <PATH>` | Mark findings whose fingerprints appear in the baseline as suppressed. |
| `--no-proc-macros` | Skip proc-macro source scans. |
| `--no-build-scripts` | Skip build scripts and their reachable local modules. |
| `--locked` | Require Cargo metadata resolution to honor the lockfile. |
| `--offline` | Run Cargo metadata without network access. |
| `--diff-lockfile <PATH>` | Restrict findings to packages new or version-changed from the supplied lockfile. |
| `--diff-git <REF>` | Compare against `Cargo.lock` at a git ref. Cannot be combined with `--diff-lockfile`. |
| `--color <auto\|always\|never>` | Set ANSI color behavior for human output; `auto` respects `NO_COLOR`. |
| `--no-inline-ignores` | Disable source-level inline suppression comments. |
| `--list-rules` | Print rule IDs, slugs, default severities, and descriptions. |
| `--explain <RULE_ID>` | Print threat context, a risky example, and remediation guidance. |

Exit status is **0** when no active finding meets the failure threshold (or `none` is selected), **1** when one does, and **2** for CLI, config, metadata, or I/O errors.

## Rule catalog

Names, default severities, and descriptions below match the built-in registry.

| Rule ID | Name | Default severity | Description |
| --- | --- | --- | --- |
| BG001 | Process execution | High | Runs external programs from build-time code. |
| BG002 | Network access | Critical | Uses network APIs during build-time code. |
| BG003 | Sensitive environment access | High | Reads potentially sensitive environment values. |
| BG004 | Sensitive path access | Critical | References sensitive user or system files. |
| BG005 | Filesystem write | High | Writes or modifies filesystem content. |
| BG006 | Dynamic library loading | High | Loads dynamic libraries at build time. |
| BG007 | Unsafe or FFI | Medium | Uses unsafe code, assembly, or foreign interfaces. |
| BG008 | Obfuscated payload | High | Contains likely encoded or opaque payload data. |
| BG009 | Path traversal include | High | Includes source outside the expected tree. |
| BG010 | Rustc flag injection | Medium | Emits Cargo directives that alter rustc behavior. |
| BG011 | Risky build dependency | Medium | Uses dependencies with capabilities often associated with staging. |
| BG012 | Unparseable source | Low | Could not parse source as Rust syntax. |
| BG013 | Trojan source Unicode | Critical | Detects bidirectional controls and suspicious invisible formatting characters. |
| BG014 | Raw syscall or executable memory | Critical | Detects syscall and executable-memory primitives used by fileless loaders. |
| BG015 | Proc-macro file read | High | Detects filesystem reads performed by proc macros during builds and IDE indexing. |

## Configuration, allowlists, and baselines

The starter config is available with `cargo buildguard --init-config`. Config policy supports scan selection, disabled rules, display threshold, and failure threshold. Allow entries match crate, version, and path glob patterns; `rules = ["*"]` allows every rule for matching findings. Severity is set by each rule and contextual analysis; config exposes global display and failure thresholds rather than per-rule severity overrides.

```toml
[policy]
fail_on = "high"
min_severity = "low"
scan_workspace = true
scan_dependencies = false
scan_proc_macros = true
scan_build_scripts = true
disabled_rules = ["BG007"]

[[allow]]
crate = "trusted-codegen-*"
version = "1.*"
rules = ["BG005"]
path = "**/build.rs"
reason = "Reviewed output writes are restricted to OUT_DIR"
```

To baseline existing findings, generate and review the file, commit it, then use it in CI:

```sh
cargo buildguard --write-baseline buildguard-baseline.json --fail-on none
cargo buildguard --baseline buildguard-baseline.json --fail-on high
```

Baselines store finding fingerprints, not line numbers, so line-only shifts do not invalidate them. Newly fingerprinted findings remain active.

Inline ignores apply to the comment's physical line or exactly the next physical line. IDs are case-insensitive and comma-separated; `*` matches all rules. An optional `--` suffix records the reason.

```rust
Command::new("protoc"); // buildguard:ignore BG001 -- reviewed local compiler invocation
// buildguard:ignore-next-line BG001, BG005 -- reviewed generated output
fs::write(path, contents);
```

Use `--no-inline-ignores` to disable inline directives.

## Output formats

- `human`: terminal diagnostics and a severity summary.
- `json`: versioned structured report with findings, locations, fingerprints, and summary.
- `sarif`: SARIF 2.1.0 for code-scanning integrations.
- `github`: GitHub Actions workflow command annotations.
- `markdown`: a summary and finding table suitable for CI artifacts or pull requests.

For pull-request scans, `--diff-lockfile old-Cargo.lock` and `--diff-git BASE_REF` limit results to new or version-changed packages. SARIF upload can use GitHub's `upload-sarif` action with `--format sarif --output buildguard.sarif`.

## Requirements and performance

Buildguard uses **Rust Edition 2024** and has **MSRV 1.85**. On this repository's release binary, using three direct invocations and reporting the median wall time:

| Scan | Median | Runs | Findings |
| --- | ---: | --- | ---: |
| `--deps-only --format json` | 104.307 ms | 107.566, 94.138, 104.307 ms | 31 |
| `--workspace-only --format json` | 45.283 ms | 45.283, 41.639, 47.422 ms | 0 |

These are local measurements and vary with the machine, Cargo metadata work, and dependency graph.

## Limitations

Buildguard is heuristic static analysis. It does not execute code, expand macros, resolve every alias or data flow, or prove that a finding is malicious. Macro bodies are inspected as token text and literal strings. Conditional compilation is not evaluated beyond excluding `#[cfg(test)]` items in proc-macro targets. A clean report is not proof that a crate is safe.

Use it alongside dependency review and advisory tools such as `cargo-vet` and `cargo-audit`; use OS-level isolation when building untrusted projects.

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
