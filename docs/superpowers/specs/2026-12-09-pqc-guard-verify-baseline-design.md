# pqc-guard — verify and baseline CI design

Date: 2026-12-09
Status: approved for implementation (owner said "dive in")
Scope: next increment after Weeks 1–2. Adds post-edit verification and incremental-adoption CI to the existing scanner. No new dependencies and no changes to the scan, CBOM, SARIF, or MCP contracts.

## 1. Intent

Close the loop the Weeks 1–2 design opened:

1. Scan and save a baseline.
2. A developer or agent migrates a finding.
3. `verify` proves every finding in the baseline is gone.
4. CI uses the same baseline to block only **new** findings, so a team can adopt the scanner without fixing existing debt first.

The baseline is the existing JSON `ScanReport`; fingerprints already provide line-insensitive identity. There is no server state, suppression comment syntax, or network call.

## 2. Goals

- `pqc-guard verify [PATH] --baseline <FILE>` exits `0` only when no baseline fingerprint remains in the current scan.
- `pqc-guard ci [PATH] --baseline <FILE>` exits `0` when every current finding's fingerprint exists in the baseline (no new findings).
- Reuse `pqc-guard scan . --format json --output pqc-baseline.json` as the baseline creation step. No new format or command.
- Count duplicate fingerprints as occurrences rather than collapsing them, because identical vulnerable calls at different lines share a fingerprint.
- Keep deterministic output and the existing `0`/`1`/`2` exit-code contract.

## 3. Non-goals

- `--update`/`baseline` command, automatic baseline rewriting, or accepting findings interactively.
- Inline suppression comments or per-finding allowlists beyond the baseline.
- Fingerprint-filtered `verify` (checking one finding while others remain). Scope the baseline to the file or directory being migrated instead.
- MCP tools for baselines, the GitHub Action, or the dashboard.
- Cross-root path normalization. Baseline fingerprints contain paths relative to the scan root; create and compare from the same root.
- Proving remediation was correct. `verify` only proves a fingerprint is absent; `ci` catches replacements that produce a different fingerprint.

## 4. CLI contract

```
pqc-guard verify [PATH] --baseline <FILE>
pqc-guard ci     [PATH] --baseline <FILE>
```

- `PATH` defaults to `.` and must be an existing directory.
- `--baseline` is required and must be a JSON `ScanReport` produced by `scan --format json`. Only `findings[].fingerprint` participates in matching.
- Output goes to stdout; diagnostics go to stderr.
- Exit codes: `0` pass, `1` gate hit, `2` usage/IO/parse/scan error.

Both commands print:

```
Baseline: <n> findings
Resolved: <n>
Remaining: <n>
New: <n>
```

`verify` then lists every remaining baseline finding as `REMAINING <path>:<line> <risk> <primitive>` and every new finding as `NEW <path>:<line> <risk> <primitive>`. New findings are informational for `verify` and do not affect its exit code.

`ci` lists new findings as `NEW ...`; resolved and remaining counts are informational.

Findings are sorted by `(file_path, line_start, rule_id)` before printing.

## 5. Matching semantics

For each fingerprint:

- `matched = min(baseline_occurrences, current_occurrences)`.
- `remaining` = `matched` current occurrences.
- `resolved` = baseline occurrences beyond `matched`.
- `new` = current occurrences beyond `matched`.

`verify` passes when `remaining` is empty. `ci` passes when `new` is empty. An empty baseline is valid: `verify` passes trivially, `ci` fails if the current scan has any finding.

Fingerprints exclude line numbers, so moving vulnerable code does not change identity. Changing the vulnerable call or its snippet does, which is why `ci` sees the replacement as new.

## 6. Data model and module

New `src/baseline.rs`:

```rust
pub fn load_baseline(path: &Path) -> Result<ScanReport, BaselineError>;
pub fn compare(current: &ScanReport, baseline: &ScanReport) -> Comparison;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Comparison {
    pub resolved: Vec<CryptoFinding>,
    pub remaining: Vec<CryptoFinding>,
    pub new: Vec<CryptoFinding>,
}

#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("failed to read baseline {path}: {source}")]
    Read { path: String, source: std::io::Error },
    #[error("baseline {path} is not a pqc-guard scan report: {source}")]
    Parse { path: String, source: serde_json::Error },
}
```

`load_baseline` reads a `ScanReport` with serde. `compare` builds fingerprint occurrence maps, assigns matched/remaining/resolved/new as in §5, and sorts each vector deterministically. `src/lib.rs` gains `pub mod baseline;`.

## 7. Approaches considered

**A. Dedicated baseline schema and a `baseline` command vs. reuse `ScanReport` — chose reuse.**
A dedicated format would be smaller, but it adds a third JSON shape, a creation command, and migration concerns. The scan report already contains fingerprints and context, so `scan --format json --output` is the creation step. Trade-off: baseline files are larger than a fingerprint list.

**B. Set matching vs. multiset occurrence matching — chose multiset.**
Fingerprints are line-insensitive, so two identical vulnerable calls in one file share a fingerprint. A set would silently collapse them and could declare a migration complete while one copy remains. Multiset counts keep `verify` conservative and let `ci` detect an added duplicate.

**C. One command with `--mode verify|ci` vs. two subcommands — chose two.**
The modes have opposite gate semantics (no remaining vs. no new) and different listings. Two subcommands match the design language and keep clap help explicit. Trade-off: shared `CompareArgs` and output helpers.

## 8. Testing

- Comparison unit tests: resolved/remaining/new, duplicate fingerprints, deterministic sorting.
- Baseline loading: valid `ScanReport` JSON, missing file, invalid JSON with exit-code-producing errors.
- CLI: `verify` fails while baseline findings remain; `verify` passes when the baseline is gone even if new findings exist; `ci` passes for known findings and fails on a new finding; missing/invalid baseline exits `2` with empty stdout.
- Full gates: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.

## 9. Done when

- Both commands exist with the exit semantics above.
- Duplicate fingerprints and empty baselines behave as specified.
- README documents baseline creation, both commands, exit codes, same-root requirement, and removes the old "no verify/baseline" limitation.
- All gates pass and the work is committed on `feat/verify-baseline`.
