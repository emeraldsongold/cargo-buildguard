# Agent guide

## Working rules

- Make focused changes that directly address the requested behavior.
- Preserve CLI exit codes: 0 clean, 1 threshold met, 2 error.
- Preserve JSON, SARIF 2.1.0, GitHub, Markdown, and human output contracts.
- Preserve finding fingerprint inputs and deterministic report ordering.
- Do not add dependencies without a clear need and explicit task scope.
- Keep `syn/printing` enabled; it supports the current `Spanned` usage.
- Keep `walkdir`; it supports direct directory scans and proc-macro source discovery.
- Keep `quote` out of direct dependencies.
- Keep zero `to_token_stream().to_string()` conversions in `src/analyzer/`.
- Load `Config` once in the CLI and pass it through `run_scan_with_config`.
- During Cargo discovery, read and parse each Rust file once; reuse the cached `syn::File` and source.
- Build one `LineIndex` for each analyzed source and share it through analyzer passes.
- Preserve `MAX_AST_DEPTH = 64` in the visitor; `syn::parse_file` overflows on 80 nested blocks on a 2 MiB debug thread.
- Keep AST traversal depth bounded; do not replace `syn::visit` with an iterative rewrite without a dedicated design request.
- Evaluate secret denylists, `..` traversal, and High/Critical sinks before benign downgrade heuristics.
- Dynamic environment reads downgrade only when the file has no High/Critical process or network sink.
- Keep shells, script/download tools, unknown executables, and dynamic shell arguments High or Critical.
- Pair heuristic changes with malicious/bypass and benign regression tests.
- Do not describe a clean scan as proof that a package is safe.
- Keep rule IDs stable and in registry order; add new IDs without reusing old ones.
- Keep SARIF output typed and at version 2.1.0; test serialized structure when touching it.
- Keep finding order deterministic across package and filesystem discovery.
- Keep portable report paths slash-normalized and fingerprints independent of line numbers.
- Do not treat an inline ignore, allowlist, or baseline match as deletion of the underlying finding.
- Preserve separate `--min-severity` display filtering and `--fail-on` exit-threshold evaluation.
- Preserve `--workspace-only` and `--deps-only` as mutually prioritizing selection modes.
- Do not add filesystem scans outside the selected package and target roots without a concrete requirement.
- Reuse cached source and parse results for module discovery; do not add a general-purpose cache layer.
- Prefer an existing focused analyzer module over adding cross-cutting visitor logic.
- Keep parser and visitor stress cases bounded and non-flaky; isolate known stack-sensitive parsing in a sized thread.
- Do not modify generated benchmark timings in README without rebuilding release and rerunning the described procedure.

## Verification gate

Run these commands before handing off a change:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
cargo check --locked
cargo test --release --test perf_smoke -- --ignored --nocapture
```

The `perf_smoke` integration test is ignored during the ordinary test suite because it measures 100 synthetic files. The final command runs it explicitly in release mode.

## Repository map

### Core source

- `src/main.rs` — CLI entry point, config loading, output selection, exit status, and rule explanation text.
- `src/cli.rs` — Clap arguments, output formats, and color modes.
- `src/lib.rs` — public scan API, config pipeline, post-processing, baselines, and report assembly.
- `src/config.rs` — TOML config parsing, validation, defaults, and starter config.
- `src/discovery.rs` — Cargo metadata, package selection, source caching, module discovery, and direct path scans.
- `src/model.rs` — finding/report types, severity, portable paths, and SHA-256 fingerprints.
- `src/rules.rs` — authoritative BG001–BG015 metadata.
- `src/baseline.rs` — versioned JSON baseline read/write.
- `src/diff.rs` — lockfile and git-ref package comparisons.

### Analyzer and output

- `src/analyzer/mod.rs` — source loading, parsing, shared line index, analyzer orchestration, and parse diagnostics.
- `src/analyzer/line_index.rs` — source line starts and line lookup.
- `src/analyzer/entropy.rs` — encoded/high-entropy payload checks.
- `src/analyzer/imports.rs` — import and path resolution helpers.
- `src/analyzer/manifest.rs` — manifest/build-dependency findings.
- `src/analyzer/suppressions.rs` — inline comment suppression parsing and application.
- `src/analyzer/visitor.rs` — AST detector, finding deduplication, sink coupling, and recursion limit.
- `src/analyzer/visitor/ast_util.rs` — AST names, literals, patterns, and common utility functions.
- `src/analyzer/visitor/calls.rs` — process, network, environment, filesystem, and API call checks.
- `src/analyzer/visitor/compiler.rs` — compiler-probe recognition and safe probe argument tracking.
- `src/analyzer/visitor/finding.rs` — rule-backed finding construction.
- `src/analyzer/visitor/literals.rs` — literal, macro token, Unicode, and payload checks.
- `src/analyzer/visitor/sinks.rs` — process/network sink discovery.
- `src/output/mod.rs` — report output module declarations.
- `src/output/human.rs` — terminal report rendering and color.
- `src/output/json.rs` — JSON serialization.
- `src/output/sarif.rs` — typed SARIF 2.1.0 serialization.
- `src/output/github.rs` — GitHub Actions annotation output.
- `src/output/markdown.rs` — Markdown report rendering.

### Tests

- `tests/analyzer_tests.rs` — analyzer findings, paths, fingerprints, modules, suppressions, and source edge cases.
- `tests/cli_flags_tests.rs` — option behavior, selection, baselines, and color flags.
- `tests/cli_tests.rs` — executable output, formats, exit codes, config, and package diffs.
- `tests/config_tests.rs` — config defaults, accepted fields, and validation errors.
- `tests/perf_smoke.rs` — ignored synthetic parse-and-analysis timing check.
- `tests/rule_negatives_tests.rs` — benign cases and malicious/high-severity safeguards for rules.
- `tests/stress_tests.rs` — malformed, oversized, and deeply nested source behavior.

## Review checklist

- Check that config loading remains single-shot in the CLI and scan-library APIs remain usable without the CLI.
- Check whether an analyzer change alters rule severity, emitted fields, ordering, or fingerprint inputs.
- Keep output and finding changes covered by tests for their relevant public format.
- Treat report schema, SARIF structure, exit codes, and rule IDs as compatibility surfaces.
- Update user documentation only from behavior confirmed in source or tests.
- Run the release performance smoke when touching parse, discovery, caching, or visitor hot paths.
