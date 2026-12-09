# verify and baseline CI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `pqc-guard verify` and `pqc-guard ci` so a saved scan baseline can prove known findings are gone and block only new findings.

**Architecture:** A new `src/baseline.rs` loads a JSON `ScanReport` baseline and compares fingerprint occurrences against a fresh scan. `main.rs` gains two clap subcommands that share `CompareArgs` and print deterministic summaries; exit codes stay `0` pass, `1` gate hit, `2` error. No new dependencies and no changes to scanning or serializers.

**Tech Stack:** Rust 2024, clap 4, serde/serde_json, thiserror, existing scanner types.

**Spec:** `docs/superpowers/specs/2026-12-09-pqc-guard-verify-baseline-design.md`

## Global Constraints

- No new dependencies.
- Exit codes: `0` pass, `1` gate hit, `2` usage/IO/parse/scan error.
- stdout carries reports only; diagnostics go to stderr.
- Deterministic finding order: `(file_path, line_start, rule_id)`.
- Baseline is the existing `ScanReport` JSON; do not add a baseline schema or command.
- Fingerprints are line-insensitive; duplicate fingerprints are counted as occurrences.
- Keep the scan, CBOM, SARIF, and MCP contracts unchanged.

## Review Focus

- Duplicate identical vulnerable calls share a fingerprint: `compare` must preserve occurrence counts so a remaining copy is never reported resolved.
- Missing or invalid baseline: exit `2`, empty stdout, never a false pass.
- Empty baseline: `verify` passes trivially; `ci` fails if the current scan has any finding.
- New findings during `verify`: listed as `NEW` but do not change the exit code; only remaining baseline findings gate.
- Baseline/current root mismatch: relative paths change fingerprints, so `ci` fails safe with new findings; README documents the same-root requirement.

---

### Task 1: Baseline loading and comparison

**Files:**
- Create: `src/baseline.rs`
- Modify: `src/lib.rs`
- Test: `tests/baseline.rs`

**Interfaces:**
- Consumes: `pqc_guard::scanner::{ScanReport}`, `pqc_guard::scanner::rules::CryptoFinding`.
- Produces:
  - `pub fn load_baseline(path: &Path) -> Result<ScanReport, BaselineError>`
  - `pub fn compare(current: &ScanReport, baseline: &ScanReport) -> Comparison`
  - `pub struct Comparison { pub resolved: Vec<CryptoFinding>, pub remaining: Vec<CryptoFinding>, pub new: Vec<CryptoFinding> }`
  - `pub enum BaselineError { Read { path: String, source: std::io::Error }, Parse { path: String, source: serde_json::Error } }`

- [ ] **Step 1: Write the failing baseline tests**

```rust
// tests/baseline.rs
use std::path::Path;

use pqc_guard::baseline::{BaselineError, compare, load_baseline};
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};

fn finding(fingerprint: &str, file_path: &str, line_start: usize) -> CryptoFinding {
    CryptoFinding {
        id: format!("id-{fingerprint}-{line_start}"),
        fingerprint: fingerprint.into(),
        rule_id: "pqc-rsa-keygen".into(),
        file_path: file_path.into(),
        line_start,
        line_end: line_start,
        language: "go".into(),
        primitive: "RSA-2048".into(),
        bits: Some(2048),
        curve: None,
        risk: QuantumRisk::Critical,
        code_snippet: "rsa.GenerateKey(rand.Reader, 2048)".into(),
        nist_replacement: "ML-KEM-768 (FIPS 203)".into(),
        recommended_crate_or_pkg: "crypto/mlkem".into(),
    }
}

fn report(findings: Vec<CryptoFinding>) -> ScanReport {
    ScanReport {
        root: "/repo".into(),
        files_scanned: 1,
        files_skipped: 0,
        findings,
        warnings: vec![],
        counts: Counts::default(),
    }
}

#[test]
fn compare_tracks_resolved_remaining_and_new_fingerprints() {
    let baseline = report(vec![finding("a", "a.go", 1), finding("b", "b.go", 2)]);
    let current = report(vec![finding("b", "b.go", 2), finding("c", "c.go", 3)]);
    let comparison = compare(&current, &baseline);

    assert_eq!(comparison.resolved.len(), 1);
    assert_eq!(comparison.resolved[0].fingerprint, "a");
    assert_eq!(comparison.remaining.len(), 1);
    assert_eq!(comparison.remaining[0].fingerprint, "b");
    assert_eq!(comparison.new.len(), 1);
    assert_eq!(comparison.new[0].fingerprint, "c");
}

#[test]
fn duplicate_fingerprints_are_counted_as_occurrences() {
    let baseline = report(vec![finding("dup", "a.go", 1), finding("dup", "a.go", 5)]);
    let current = report(vec![finding("dup", "a.go", 9)]);
    let comparison = compare(&current, &baseline);
    assert_eq!(comparison.remaining.len(), 1);
    assert_eq!(comparison.resolved.len(), 1);
    assert!(comparison.new.is_empty());

    let baseline = report(vec![finding("dup", "a.go", 1)]);
    let current = report(vec![
        finding("dup", "a.go", 4),
        finding("dup", "a.go", 8),
    ]);
    let comparison = compare(&current, &baseline);
    assert_eq!(comparison.remaining.len(), 1);
    assert_eq!(comparison.new.len(), 1);
    assert!(comparison.resolved.is_empty());
}

#[test]
fn findings_are_sorted_by_location() {
    let baseline = report(vec![]);
    let current = report(vec![
        finding("z", "z.go", 1),
        finding("a", "a.go", 9),
        finding("b", "a.go", 2),
    ]);
    let comparison = compare(&current, &baseline);
    let paths: Vec<_> = comparison
        .new
        .iter()
        .map(|finding| (finding.file_path.as_str(), finding.line_start))
        .collect();
    assert_eq!(paths, vec![("a.go", 2), ("a.go", 9), ("z.go", 1)]);
}

#[test]
fn load_baseline_reads_scan_report_json() {
    let dir = std::env::temp_dir().join(format!("pqc-guard-baseline-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("baseline.json");
    let expected = report(vec![finding("a", "a.go", 1)]);
    std::fs::write(&path, serde_json::to_string(&expected).unwrap()).unwrap();

    let loaded = load_baseline(&path).unwrap();
    assert_eq!(loaded.findings.len(), 1);
    assert_eq!(loaded.findings[0].fingerprint, "a");

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn load_baseline_rejects_invalid_json() {
    let dir = std::env::temp_dir().join(format!("pqc-guard-baseline-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("bad.json");
    std::fs::write(&path, "{not json").unwrap();

    let error = load_baseline(&path).unwrap_err();
    assert!(matches!(error, BaselineError::Parse { .. }), "{error:?}");

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn load_baseline_rejects_missing_file() {
    let error = load_baseline(Path::new("/definitely/not/here.json")).unwrap_err();
    assert!(matches!(error, BaselineError::Read { .. }), "{error:?}");
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --test baseline`
Expected: FAIL — `pqc_guard::baseline` does not exist.

- [ ] **Step 3: Implement `src/baseline.rs` and register it**

Implement:
- `BaselineError` exactly as in the spec, with display messages naming the baseline path.
- `load_baseline`: `fs::read_to_string`, map I/O failures to `Read { path: path.display().to_string(), source }`, then `serde_json::from_str::<ScanReport>`, map parse failures to `Parse`.
- `Comparison` with public vectors and `#[derive(Debug, Default, Clone, PartialEq)]`.
- `compare`:
  - Build `BTreeMap<&str, Vec<&CryptoFinding>>` for baseline and current fingerprints.
  - For the union of fingerprint keys, `matched = baseline.len().min(current.len())`; current `[..matched]` are `remaining`, current `[matched..]` are `new`, baseline `[matched..]` are `resolved`.
  - Sort each vector by `(file_path, line_start, rule_id)` before returning.
- `src/lib.rs`: add `pub mod baseline;` in alphabetical order.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --test baseline`
Expected: PASS, 6 tests.

- [ ] **Step 5: Commit**

```bash
git add src/baseline.rs src/lib.rs tests/baseline.rs
git commit -m "feat: compare scans against a fingerprint baseline"
```

---

### Task 2: `verify` subcommand

**Files:**
- Modify: `src/main.rs`
- Test: `tests/cli.rs`

**Interfaces:**
- Consumes: `baseline::{compare, load_baseline, Comparison}`, `scanner::scan_directory`, `scanner::ScanReport`.
- Produces:
  - `struct CompareArgs { path: PathBuf, baseline: PathBuf }`
  - `Commands::Verify(CompareArgs)`
  - `fn run_verify(args: CompareArgs) -> anyhow::Result<ExitCode>`
  - `fn print_counts(baseline: &ScanReport, comparison: &Comparison)`
  - `fn print_finding(label: &str, finding: &CryptoFinding)`

- [ ] **Step 1: Write the failing CLI tests**

Add to `tests/cli.rs`:

```rust
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-guard-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn verify_fails_while_baseline_findings_remain() {
    let dir = temp_dir("verify-remaining");
    let baseline = dir.join("baseline.json");
    let scan = bin()
        .args(["scan", "tests/fixtures/go", "--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let out = bin()
        .args(["verify", "tests/fixtures/go", "--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Remaining:"), "{stdout}");
    assert!(stdout.contains("REMAINING"), "{stdout}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_passes_when_baseline_is_gone_and_ignores_new_findings() {
    let dir = temp_dir("verify-clean");
    let clean = dir.join("clean");
    std::fs::create_dir_all(&clean).unwrap();
    let baseline = dir.join("baseline.json");
    let scan = bin()
        .args(["scan"])
        .arg(&clean)
        .args(["--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let out = bin()
        .args(["verify", "tests/fixtures/go", "--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Remaining: 0"), "{stdout}");
    assert!(stdout.contains("New:"), "{stdout}");
    std::fs::remove_dir_all(dir).unwrap();
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --test cli verify_`
Expected: FAIL — `verify` is not a recognized subcommand.

- [ ] **Step 3: Implement the `verify` command**

In `src/main.rs`:
- Imports: `pqc_guard::baseline::{Comparison, compare, load_baseline};`, `pqc_guard::scanner::rules::CryptoFinding`.
- Add `CompareArgs` with `path` (default `.`) and required `--baseline`.
- Add `Verify(CompareArgs)` to `Commands` and dispatch to `run_verify`.
- `run_verify`:
  - `let baseline = load_baseline(&args.baseline)?;`
  - `let report = scan_directory(&args.path)?;`
  - `let comparison = compare(&report, &baseline);`
  - `print_counts(&baseline, &comparison);`
  - Print `REMAINING` for `comparison.remaining`, then `NEW` for `comparison.new`.
  - Return `1` when `comparison.remaining` is non-empty, else `0`.
- `print_counts` prints the four lines `Baseline: N findings`, `Resolved: N`, `Remaining: N`, `New: N`.
- `print_finding` prints `"{label} {file_path}:{line_start} {risk} {primitive}"` using `finding.risk.as_str()`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --test cli verify_`
Expected: PASS, 2 tests.

- [ ] **Step 5: Commit**

```bash
git add src/main.rs tests/cli.rs
git commit -m "feat: add verify command for baseline resolution"
```

---

### Task 3: `ci` subcommand

**Files:**
- Modify: `src/main.rs`
- Test: `tests/cli.rs`

**Interfaces:**
- Consumes: `CompareArgs`, `run_verify` helpers, `baseline::{compare, load_baseline}`.
- Produces: `Commands::Ci(CompareArgs)` and `fn run_ci(args: CompareArgs) -> anyhow::Result<ExitCode>`.

- [ ] **Step 1: Write the failing CLI tests**

Add to `tests/cli.rs`:

```rust
#[test]
fn ci_passes_for_known_findings_and_fails_on_new_ones() {
    let dir = temp_dir("ci");
    let baseline = dir.join("baseline.json");
    let scan = bin()
        .args(["scan", "tests/fixtures/go", "--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let known = bin()
        .args(["ci", "tests/fixtures/go", "--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(known.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&known.stdout).contains("New: 0"));

    let extra = dir.join("extra.go");
    std::fs::write(
        &extra,
        r#"package extra

import (
    "crypto/rand"
    "crypto/rsa"
)

func generate() {
    rsa.GenerateKey(rand.Reader, 2048)
}
"#,
    )
    .unwrap();
    let new = bin()
        .args(["ci"])
        .arg(&dir)
        .args(["--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(new.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&new.stdout);
    assert!(stdout.contains("NEW"), "{stdout}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn compare_commands_reject_missing_or_invalid_baseline() {
    let missing = bin()
        .args([
            "verify",
            "tests/fixtures/go",
            "--baseline",
            "/definitely/not/here.json",
        ])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(!missing.stderr.is_empty());

    let dir = temp_dir("bad-baseline");
    let bad = dir.join("bad.json");
    std::fs::write(&bad, "{not json").unwrap();
    let invalid = bin()
        .args(["ci", "tests/fixtures/go", "--baseline"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(!invalid.stderr.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cargo test --test cli ci_`
Expected: FAIL — `ci` is not a recognized subcommand.

- [ ] **Step 3: Implement the `ci` command**

In `src/main.rs`:
- Add `Ci(CompareArgs)` to `Commands` and dispatch to `run_ci`.
- `run_ci` mirrors `run_verify`: load baseline, scan, compare, `print_counts`, then print `NEW` for `comparison.new`.
- Return `1` when `comparison.new` is non-empty, else `0`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cargo test --test cli ci_ && cargo test --test cli compare_commands`
Expected: PASS, 2 tests.

- [ ] **Step 5: Commit**

```bash
git add src/main.rs tests/cli.rs
git commit -m "feat: add ci command that gates on new findings"
```

---

### Task 4: README and final verification

**Files:**
- Modify: `README.md`
- Modify: any file flagged by `cargo fmt`/`clippy`

**Interfaces:**
- Consumes: everything above.
- Produces: user-facing baseline documentation and a green build.

- [ ] **Step 1: Update `README.md`**

Add a "Baselines and CI" section after the scan examples:

```bash
# Save the current findings as a baseline
pqc-guard scan . --format json --output pqc-baseline.json

# After a migration, fail while any baseline finding remains
pqc-guard verify . --baseline pqc-baseline.json

# In CI, fail only when the scan finds something not in the baseline
pqc-guard ci . --baseline pqc-baseline.json
```

Document:
- `verify` exits `1` while any baseline fingerprint remains; new findings are printed but informational.
- `ci` exits `1` only when the scan has a fingerprint absent from the baseline.
- Both exit `2` for a missing/invalid baseline or scan error.
- Baselines are ordinary scan JSON; only fingerprints are matched.
- Fingerprints ignore line numbers but include relative path, rule, and normalized snippet, so create and compare from the same root.
- Duplicate identical calls are counted as separate occurrences.
- Replace the old limitation line "No `verify` command or `ci --baseline` yet; only whole-tree scans." with "No automatic baseline update or inline suppression comments; scope a baseline to the files being migrated." Keep the other limitations.

- [ ] **Step 2: Run the full verification**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: all commands exit 0; every test passes.

- [ ] **Step 3: Fix anything the gates find and re-run**

Apply `cargo fmt` and address clippy lints without changing behavior. Re-run until green.

- [ ] **Step 4: Commit**

```bash
git add README.md
git add -u
git commit -m "docs: document baseline verify and CI workflows"
```

---

## Self-Review Notes

- **Spec coverage:** §2 commands and semantics (Tasks 2–3), §4 CLI/output (Tasks 2–3), §5 occurrence matching (Task 1), §6 module/API (Task 1), §8 testing (Tasks 1–4), §9 docs (Task 4).
- **Deliberate trims:** no `--fingerprint` filter, no baseline-update command, no MCP baseline tool, no cross-root normalization. All recorded in the spec's non-goals.
- **Interface consistency:** `Comparison` field names (`resolved`, `remaining`, `new`) and `load_baseline`/`compare` signatures are used identically in Tasks 1–3; `CompareArgs` is shared by `verify` and `ci`.
- **Review focus tests:** duplicate fingerprints (Task 1), missing/invalid baseline and empty baseline (Tasks 2–3), new findings during verify (Task 2), same-root behavior documented (Task 4).
