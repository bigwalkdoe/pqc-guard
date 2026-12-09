#![cfg(feature = "dashboard")]

use pqc_guard::dashboard::{Storage, StorageError};
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};

fn finding(fingerprint: &str, file: &str, line: usize) -> CryptoFinding {
    CryptoFinding {
        id: format!("id-{fingerprint}"),
        fingerprint: fingerprint.into(),
        rule_id: "pqc-rsa-keygen".into(),
        file_path: file.into(),
        line_start: line,
        line_end: line,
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
        root: ".".into(),
        files_scanned: 1,
        files_skipped: 0,
        findings,
        warnings: vec![],
        counts: Counts::default(),
    }
}

#[test]
fn storage_round_trips_reports_and_computes_drift() {
    let storage = Storage::open_in_memory().unwrap();
    let r1 = report(vec![finding("a", "a.go", 1), finding("b", "b.go", 2)]);
    let r2 = report(vec![finding("b", "b.go", 2), finding("c", "c.go", 3)]);

    storage
        .insert_report("default", "repo1", "commit1", Some("main"), &r1)
        .unwrap();
    storage
        .insert_report("default", "repo1", "commit2", Some("main"), &r2)
        .unwrap();

    let repos = storage.list_repos(None).unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0].org, "default");
    assert_eq!(repos[0].name, "repo1");
    assert_eq!(repos[0].report_count, 2);

    let reports = storage.list_reports("repo1").unwrap();
    assert_eq!(reports.len(), 2);

    let drift = storage.drift("repo1", None, None).unwrap();
    assert_eq!(drift.resolved, 1);
    assert_eq!(drift.remaining, 1);
    assert_eq!(drift.new, 1);
    assert_eq!(drift.new_findings.len(), 1);
}

#[test]
fn drift_requires_two_reports() {
    let storage = Storage::open_in_memory().unwrap();
    let r1 = report(vec![finding("a", "a.go", 1)]);
    storage
        .insert_report("default", "repo1", "commit1", None, &r1)
        .unwrap();
    let err = storage.drift("repo1", None, None).unwrap_err();
    assert!(matches!(err, StorageError::NotFound(_)));
}
