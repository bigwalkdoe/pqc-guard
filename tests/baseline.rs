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
    let current = report(vec![finding("dup", "a.go", 4), finding("dup", "a.go", 8)]);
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
