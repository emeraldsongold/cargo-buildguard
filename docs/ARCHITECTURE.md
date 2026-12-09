# Architecture

## Scan pipeline

The command-line entry point is `src/main.rs`; option definitions live in `src/cli.rs`.

1. Clap parses the command and handles `--init-config`, `--list-rules`, and `--explain` early.
2. The CLI loads the selected config once, falling back to `buildguard.toml` in the current directory or `Config::default()`.
3. It builds `ScanOptions` and calls `run_scan_with_config`, passing the loaded `Config` by reference.
4. `src/lib.rs` validates mutually exclusive diff modes and calls discovery.
5. Cargo scans invoke `cargo metadata` once. Direct `--path` scans bypass Cargo metadata.
6. Discovery selects workspace or dependency packages, build scripts, reachable local modules, and proc-macro source files.
7. Build-script module discovery stores each canonical source path with its source and parse result. The analyzer reuses the cached `syn::File` instead of reparsing it.
8. The analyzer creates a shared `LineIndex` for the source and runs source-level checks, the AST visitor, and inline suppression parsing.
9. Library post-processing applies disabled rules, configured allowlist entries, and loaded baseline fingerprints.
10. The CLI applies the failure threshold, filters displayed severities, renders the selected output, and returns the corresponding status.

The CLI exits 0 when no unsuppressed finding meets the threshold, 1 when one does, and 2 for CLI, configuration, metadata, or I/O errors. `--fail-on none` disables threshold failure. Suppression affects failure evaluation but suppressed findings remain in reports unless removed by another filter.

Selection precedence is explicit: `--workspace-only` selects workspace members and `--deps-only` selects non-members. With neither flag, config policy controls workspace and dependency inclusion. The flags for build scripts and proc macros intersect with config policy rather than enabling a disabled target class.

Diff filtering compares `(package name, version)` pairs. A package is included when it is new or its version differs from the selected prior lockfile. Diff filtering occurs before allowlist and baseline processing, so findings from unchanged packages are not emitted in that scan.

## Discovery and source lifecycle

`src/discovery.rs` maps Cargo metadata targets to package scan choices. Workspace members and dependencies are selected according to `--workspace-only`, `--deps-only`, and config policy. `--no-build-scripts` and `--no-proc-macros` further restrict target kinds.

A build script can declare local modules. Discovery follows those module paths under the package root, avoids revisiting canonical paths, and caches both source text and `Result<syn::File, _>`. Proc-macro scanning walks Rust files under proc-macro source directories and shares the package source cache where paths overlap. Manifests receive separate dependency-risk checks.

The analyzer supports direct path scans as well. A direct directory scan skips `.git` and `target`, and source files larger than 10 MiB are reported as BG012 rather than loaded for full analysis.

For a Cargo build script, the declared `build.rs` target is the module-collection root. Reachable `mod` declarations are resolved relative to Rust's module layout and constrained to the package root. A canonical-path visited set prevents repeated traversal and module cycles. Discovery records each source's parse success or parse error so analysis does not repeat I/O or parsing.

`src/analyzer/mod.rs` owns source parsing and analyzer setup. For parsed files, it constructs one `LineIndex` from the loaded source and passes it through the visitor. The index stores newline offsets for constant-time line-slice lookup. Findings use AST spans for positions and the original source for snippets and inline comments.

The visitor reads locations through that index rather than splitting the source independently in each check. Unicode scanning also consumes the same source/index pair. Parse failures use a low BG012 and still run source-level Unicode and, when enabled, inline-suppression checks.

## Analyzer modules

`src/analyzer/visitor.rs` owns `Detector`, a `syn::visit::Visit` implementation. The visitor delegates focused checks to modules under `src/analyzer/visitor/`:

- `ast_util.rs` resolves names, simple values, patterns, and source-related AST details.
- `imports.rs` tracks imports and resolves selected standard-library and external names.
- `calls.rs` checks process, network, environment, filesystem, library-loading, and related API calls.
- `compiler.rs` recognizes a narrow set of benign Rust compiler probes and tracks command arguments.
- `literals.rs` checks literal and macro content, suspicious Unicode, encoded data, and related payload signals.
- `sinks.rs` identifies process and network sinks used by file-level environment severity coupling.
- `finding.rs` creates rule-backed findings using the registry in `src/rules.rs`.
- `entropy.rs` estimates whether opaque strings or byte data resemble encoded payloads.
- `manifest.rs` checks build dependencies and proc-macro dependencies.
- `suppressions.rs` parses actual line comments while skipping strings and nested block comments.

Call checks use import resolution and selected local bindings; they do not implement whole-program type resolution. The visitor maintains scopes while walking blocks and functions so simple shadowing does not leak values across unrelated scopes. Macro token text is inspected where syntax is available, but macros are not expanded or executed.

The visitor preserves `MAX_AST_DEPTH = 64` and emits a low BG012 when deeper expression traversal is skipped. Parsing is a separate operation: `syn::parse_file` overflows for 80 nested blocks on a 2 MiB debug test thread. The regression uses an 8 MiB thread to cover the 80-block parse-and-analysis path safely.

## Signal and severity model

Findings begin with rule-specific default severities from `src/rules.rs`; individual checks can raise or lower severity based on observed context. The model is intentionally intra-procedural and conservative rather than a full Rust type or data-flow analysis.

Simple bindings are tracked for values such as `OUT_DIR`, `TARGET`, Rust compiler variables, and selected paths. Writes under `OUT_DIR` can be downgraded. Compiler invocations are downgraded only when executable provenance and arguments match recognized probe patterns; unknown executables, shell/script tools, downloaders, and dynamic shell arguments remain high risk.

Sensitive environment keys and other denylisted signals retain their severity. Dynamic environment reads are lowered only if the file has no High or Critical process or network sink. Process and network checks therefore remain security gates for this benign-context downgrade. Path traversal checks retain `..` handling before benign path classifications.

No heuristic proves behavior safe. Macros are not expanded, conditional compilation is not generally evaluated, and indirect aliases or cross-function data flow may be unresolved. Proc-macro `#[cfg(test)]` items are excluded from proc-macro target scans.

Severity is an ordinal value (`low`, `medium`, `high`, `critical`) shared by renderers and policy checks. High and Critical findings map to SARIF `error`; Medium maps to `warning`; Low maps to `note`. GitHub annotations use `error`, `warning`, and `notice` for those same severity bands.

## Policy, suppressions, and baselines

Config is represented by `Config` and `Policy` in `src/config.rs`. Policy controls scan inclusion, disabled rule IDs, minimum displayed severity, and failure threshold. `AllowRule` matches crate glob, optional version glob, optional path glob, rule IDs, and a required reason. Config validation rejects unknown rule IDs and malformed globs.

Inline directives are parsed from source comments and mark findings suppressed. They can target the current line or exactly the next physical line. `--no-inline-ignores` disables this pass.

`src/baseline.rs` stores a versioned JSON array of fingerprints and associated metadata. Baseline lookup suppresses a finding when its fingerprint is present. Writing a baseline records active, unsuppressed findings in fingerprint-sorted order.

`src/diff.rs` compares package name/version pairs from a prior lockfile or a lockfile at a git ref. The scan report is filtered to new or version-changed packages before policy post-processing.

Policy suppression retains a reason on the finding. Inline suppression, an allowlist match, and a baseline match are independent sources; policy processing marks a finding suppressed rather than removing it. Disabled rules are removed before allowlist/baseline evaluation. The CLI uses suppressed status for threshold calculation and output renderers can indicate or omit suppressed findings according to format behavior.

## Fingerprints and output contracts

`src/model.rs` computes fingerprints with SHA-256. The digest input is the package name, rule ID, portable relative file path, and normalized snippet or message, separated by zero bytes. The first 16 digest bytes are rendered as 32 lowercase hexadecimal characters. Line numbers are intentionally excluded so line shifts preserve identity.

Report output modules are kept separate: `human.rs`, `json.rs`, `sarif.rs`, `github.rs`, and `markdown.rs`. SARIF is serialized from typed structures and declares version 2.1.0. Keep path normalization portable, report ordering deterministic, and public JSON fields and SARIF structure stable when adding findings or formatters.

JSON preserves the report model's schema version, scanned packages and files, findings, and severity summary. Finding records include the rule ID, slug, severity, target kind, source span, message, snippet, rationale, fingerprint, and suppression state. SARIF includes registry rules and line-hash fingerprints; it intentionally maps the public finding fingerprint to SARIF's partial-fingerprint property.

Human output is the default and applies the selected color mode. GitHub output emits workflow annotations for active findings. Markdown output includes scan counts and finding details. All renderers consume the same assembled `ScanReport`; format-specific code should not rerun analysis or modify severities.

## Adding a rule (BG016+) or formatter

1. Define the new rule ID, slug, name, default severity, and description in `src/rules.rs` in identifier order.
2. Add focused detection in the narrowest existing analyzer module; preserve the denylist, traversal, and sink ordering rules above.
3. Add paired benign and malicious tests in `tests/rule_negatives_tests.rs`, plus analyzer tests for source locations or fingerprints when relevant.
4. Check that registry-backed explain and SARIF metadata include the rule without changing existing IDs or fingerprints.
5. For an output format, add a module under `src/output/`, connect it in `src/output/mod.rs` and `src/main.rs`, and test the rendered schema and exit behavior.
6. Run the full verification gate in `AGENTS.md`, including the ignored release `perf_smoke` check for performance-sensitive changes.

## Performance and compatibility checks

Cargo metadata and Rust parsing have separate costs. Avoid attributing Cargo's metadata floor to AST analysis. The ignored smoke test writes 100 small files and measures standalone parse plus analysis; it is a regression signal, not a stable cross-machine benchmark.

Before changing source caching or visitor traversal, check file counts and repeated module paths. Keep analysis state scoped to one package/file unless a measured need justifies broader reuse. Avoid caching report output or introducing another abstraction around the existing parsed AST cache.

Before release, verify that the lockfile did not change for documentation-only updates. Run the formatter, warning-free Clippy, all targets, locked check, and explicit release smoke command from `AGENTS.md`.

Compatibility review should compare representative JSON and SARIF output as well as finding fingerprints. Changes to rule descriptions update registry metadata in rule listings and SARIF, while changes to rule IDs or fingerprint inputs can affect downstream baselines and should be treated as deliberate migrations.

`cargo check --locked` validates that the dependency graph remains reproducible. Documentation-only changes should not require lockfile edits. Cargo dependency features are deliberately kept narrow; adding a feature can affect compile time even when no crate is added.

`syn/printing` remains enabled for the current span-related API usage. `walkdir` is used for direct path scans and proc-macro trees. Keep `quote` out of direct dependencies and avoid converting ASTs to token strings for analysis; match syntax nodes directly.

The visitor's recursion ceiling is a safety bound for AST traversal, not a parser recursion setting. The 80-block test uses an 8 MiB thread because parsing alone exceeds a 2 MiB debug thread stack. Do not interpret that test as evidence that arbitrary nesting is supported.

When documenting performance, state whether timing includes Cargo metadata, process startup, or parsing. The README records direct release-binary wall time for representative workspace and dependency scans, each as a three-run median.

The repository's performance smoke test is intentionally ignored in `cargo test --all-targets`; run it explicitly in release mode when required by the verification gate. Its generated sources are temporary and do not change the repository.

Review test coverage by layer: analyzer tests cover detections and identity, CLI tests cover user-visible behavior, config tests cover policy parsing, and stress tests cover parser and visitor limits. Add regression coverage at the narrowest layer that proves the intended contract.
