# Architecture

`pqc-guard` is a single Rust binary with no runtime services. It scans source trees for quantum-vulnerable cryptography, emits CBOM/SARIF, and serves migration recipes over MCP.

## Module map

- `src/lib.rs` — public module surface: `baseline`, `cbom`, `mcp`, `playbook`, `scanner`.
- `src/main.rs` — clap CLI: `scan`, `verify`, `ci`, `mcp`. Shared `ScanArgs`/`CompareArgs`, rendering, warnings.
- `src/scanner/` — tree-sitter walk and rule engine.
  - `mod.rs` — `scan_directory`, `ScanReport`, `ScanError`, ignored-dir filtering, file-size/UTF-8 handling.
  - `engine.rs` — language detection, parser setup, query execution, finding construction, fingerprinting.
  - `rules.rs` — rule definitions, `CryptoFinding`, `Counts`, `QuantumRisk`, replacement metadata.
- `src/baseline.rs` — load a JSON `ScanReport` baseline and compare fingerprint occurrences (`resolved`/`remaining`/`new`).
- `src/cbom/` — serializers: `cyclonedx.rs` (CycloneDX 1.6 CBOM), `sarif.rs` (SARIF 2.1.0).
- `src/playbook.rs` — embedded FIPS 203/204 recipes; `lookup(language, primitive, mode)`.
- `src/mcp/` — stdio MCP server exposing `scan_codebase` and `get_pqc_remediation_recipe`.

## Scan flow

1. `scan_directory(root)` walks with `ignore::WalkBuilder` (standard filters + ignored dirs), collects supported files.
2. Each file is parsed with the matching tree-sitter grammar; queries in `rules/*.scm` capture vulnerable calls.
3. `engine.rs` builds `CryptoFinding` with a UUIDv5 id and a line-insensitive fingerprint, then sorts by `(file_path, line_start, rule_id)`.
4. `ScanReport` aggregates findings, warnings, and counts.
5. `run_scan` optionally filters to critical severity, renders (table/json/cyclonedx/sarif), writes output, and applies `--fail-on`.

## Contracts

- **Fingerprint:** line-insensitive identity combining scan-relative path, rule, and normalized snippet. Used by `verify`/`ci` and by SARIF `partialFingerprints`.
- **Baseline:** an ordinary `scan --format json` report. Only `findings[].fingerprint` participates; duplicates are counted as occurrences (multiset matching).
- **CBOM:** CycloneDX 1.6, deterministic serial numbers and (with `SOURCE_DATE_EPOCH`) timestamps.
- **SARIF:** 2.1.0, one result per finding with rule metadata.
- **Exit codes:** `0` pass, `1` gate hit, `2` error, for all commands.

## MCP

`pqc-guard mcp` runs over stdio. Tools:
- `scan_codebase(path, severity)` — returns the JSON report.
- `get_pqc_remediation_recipe(language, primitive, mode)` — returns embedded FIPS 203/204 guidance.

Recipes are compiled in from `playbooks/` via `include_str!`.

## GitHub Action

Composite action at the repo root (`action.yml`). Builds from source with `--locked`, caches with `Swatinem/rust-cache`, generates SARIF, uploads artifact (and optionally to code scanning), then gates via `ci`/`scan`. Dogfooded in `.github/workflows/pqc-guard.yml`. See README for inputs/outputs.

## Testing

- Unit/integration tests under `tests/` (abi_smoke, baseline, cbom, cli, engine, go/python/rust rules, mcp_tools, moderate_rules, playbook, rmcp_smoke, rules, sarif, walker).
- `tests/fixtures/` provides clean/decoy/vulnerable samples per language.
- Gates: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
