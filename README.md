# cargo-buildguard

**Statically inspect Rust `build.rs` scripts, their local modules, and procedural macro crates for supply-chain risks.** `cargo-buildguard` parses source with `syn` and discovers Cargo targets with `cargo metadata`; it does not compile or execute scanned build scripts or proc-macro code.

Build scripts and procedural macros run with the privileges of the build process. They can read credentials, contact the network, launch programs, and modify files before an application is run. Buildguard makes suspicious patterns visible during review and CI.

## Quick start

```sh
cargo install --path .
cargo buildguard
cargo buildguard --path ./path/to/build.rs
```

Use `--manifest-path` to select a workspace manifest. `--path` scans a standalone Rust file or a directory without invoking Cargo metadata. Directory scans skip `.git` and `target`; source files over 10 MiB are skipped with a low severity `BG012` finding.

## CLI reference

| Option | Description |
| --- | --- |
| `--manifest-path <PATH>` | Cargo manifest; defaults to `./Cargo.toml` when `--path` is absent. |
| `--path <PATH>` | Scan a Rust file or directory directly. |
| `--config <PATH>` | Read a `buildguard.toml`; otherwise discover one in the current directory. |
| `--init-config` | Write a commented starter config in the current directory. |
| `--force` | Replace an existing file when used with `--init-config`. |
| `--format <human\|json\|sarif\|github\|markdown>` | Select report format; default `human`. |
| `--output <PATH>` | Write the report to a file. |
| `--fail-on <critical\|high\|medium\|low\|none>` | Failure threshold; default `high`, overrides config. |
| `--min-severity <critical\|high\|medium\|low>` | Hide lower severity findings; default `low` (or config policy). |
| `--workspace-only` | Scan workspace packages only. |
| `--deps-only` | Scan dependency packages only. |
| `--no-proc-macros` | Skip proc-macro crate sources. |
| `--no-build-scripts` | Skip build scripts and local helper modules. |
| `--offline` | Pass Cargo metadata's offline option. |
| `--locked` | Pass Cargo metadata's locked option. |
| `--baseline <PATH>` | Suppress findings already recorded in a JSON baseline. |
| `--write-baseline <PATH>` | Write active finding fingerprints to a JSON baseline. |
| `--list-rules` | List rule IDs, default severities, and descriptions. |
| `--explain <RULE_ID>` | Print threat context and remediation guidance for a rule. |
| `--no-inline-ignores` | Disable source inline suppressions. |
| `--diff-lockfile <PATH>` | Scan only packages new or version-changed since a lockfile. |
| `--diff-git <GIT_REF>` | Compare against `Cargo.lock` at a git ref. |
| `--color <auto\|always\|never>` | Control ANSI color for human output. `auto` respects `NO_COLOR`. |

Exit codes are `0` when the scan completes without active findings at or above the threshold (or when the threshold is `none`), `1` when such findings exist, and `2` for CLI, config, metadata, or I/O errors.

## Rule catalog

| ID | Default severity | Detection |
| --- | --- | --- |
| BG001 | High | External process execution; critical for shell, download, interpreter, and similar commands. |
| BG002 | Critical | Network APIs and common HTTP/network clients. |
| BG003 | High | Environment enumeration or reads of unknown values; critical for sensitive credential and profile keys. |
| BG004 | Critical | References to sensitive credential, profile, or system paths. |
| BG005 | High | Filesystem writes and destructive changes; writes to `OUT_DIR` are low. |
| BG006 | High | Dynamic library loading APIs. |
| BG007 | Medium | Unsafe blocks/functions, FFI declarations, and inline assembly. |
| BG008 | High | High-entropy data and included executable or opaque payload files. |
| BG009 | High | Include or module paths that traverse outside the source tree. |
| BG010 | Medium | Cargo output directives that alter rustc arguments or environment. |
| BG011 | Medium | Build or proc-macro dependencies associated with networking, execution, system discovery, or payload staging. |
| BG012 | Low | Rust syntax that cannot be parsed, or files skipped because they exceed the size limit. |
| BG013 | Critical | Bidirectional control and suspicious invisible Unicode characters. |
| BG014 | Critical | Raw syscalls and executable-memory primitives. |
| BG015 | High | Filesystem reads in proc macros; relative manifest reads are low. |


## Inline suppressions and pull request scans

Use a same-line directive or a directive on the immediately preceding physical line. The next-line form applies strictly to line `n + 1`; blank and attribute-only lines are not skipped. Rule IDs are case-insensitive, comma-separated, and `*` matches all rules. An optional `--` suffix records the review reason.

```rust
Command::new("protoc"); // buildguard:ignore BG001 -- invokes local protobuf compiler
// buildguard:ignore-next-line BG001, BG005 -- generates bindings in custom dir
fs::write(path, contents);
// buildguard:ignore * -- audited build script
```

For pull requests, `--diff-lockfile old-Cargo.lock` compares package name/version pairs; `--diff-git BASE_REF` obtains the old lockfile from git. For example: `cargo buildguard --manifest-path Cargo.toml --diff-git origin/main --format markdown`. GitHub workflow annotations are available with `--format github`.

## Policy and baselines

Use allow entries for reviewed exceptions. Crate, version, and path fields accept glob patterns; an empty `rules` list or `"*"` allows every rule for the matching crate.

```toml
[policy]
fail_on = "high"
scan_workspace = true
scan_dependencies = false

[[allow]]
crate = "trusted-codegen-*"
version = "1.*"
rules = ["BG005"]
path = "**/build.rs"
reason = "Reviewed generated files are written only below OUT_DIR"
```

To establish a reviewed baseline, run `cargo buildguard --write-baseline buildguard-baseline.json --fail-on none`, inspect and commit the generated file, then pass `--baseline buildguard-baseline.json` in CI. New fingerprints remain active; line-only shifts do not change fingerprints.

## GitHub Actions SARIF upload

```yaml
name: Buildguard
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Scan
        run: cargo run -- --manifest-path Cargo.toml --workspace-only --format sarif --output buildguard.sarif
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: buildguard.sarif
```

## Limitations

Buildguard is heuristic static analysis. It does not execute code, expand procedural or declarative macros, resolve every alias or data flow, or prove that a finding is malicious. Macro bodies are inspected as token text and literal strings; conditional compilation is not evaluated beyond excluding `#[cfg(test)]` items in proc-macro targets. A clean report is not proof that a crate is safe.

Use it alongside dependency review and advisory tools such as `cargo-vet` and `cargo-audit`, and use OS-level isolation when building untrusted projects. Those controls address different risks; none substitutes for careful review of the build environment.

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
