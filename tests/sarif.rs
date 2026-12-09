use pqc_guard::cbom::sarif::to_sarif;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use pqc_guard::scanner::ScanReport;

fn report(path: &str, risk: QuantumRisk) -> ScanReport {
    ScanReport {
        root: "/repo".into(),
        files_scanned: 1,
        files_skipped: 0,
        findings: vec![CryptoFinding {
            id: "i".into(),
            fingerprint: "fp-1".into(),
            rule_id: "pqc-rsa-keygen".into(),
            file_path: path.into(),
            line_start: 7,
            line_end: 7,
            language: "go".into(),
            primitive: "RSA-2048".into(),
            bits: Some(2048),
            curve: None,
            risk,
            code_snippet: "x".into(),
            nist_replacement: "ML-KEM-768 (FIPS 203)".into(),
            recommended_crate_or_pkg: "crypto/mlkem".into(),
        }],
        warnings: vec![],
        counts: Counts::default(),
    }
}

#[test]
fn maps_risk_to_sarif_level_and_keeps_fingerprint() {
    let critical = to_sarif(&report("a.go", QuantumRisk::Critical), "0.1.0");
    assert_eq!(critical["runs"][0]["results"][0]["level"], "error");
    assert_eq!(
        critical["runs"][0]["results"][0]["partialFingerprints"]["pqcGuard/v1"],
        "fp-1"
    );
    assert_eq!(
        critical["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        7
    );
    let moderate = to_sarif(&report("a.go", QuantumRisk::Moderate), "0.1.0");
    assert_eq!(moderate["runs"][0]["results"][0]["level"], "warning");
}

#[test]
fn encodes_spaces_in_artifact_uris() {
    let s = to_sarif(&report("dir/a b.go", QuantumRisk::Critical), "0.1.0");
    assert_eq!(
        s["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "dir/a%20b.go"
    );
}

#[test]
fn declares_every_rule_once() {
    let s = to_sarif(&report("a.go", QuantumRisk::Critical), "0.1.0");
    let rules = s["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert_eq!(rules.len(), 12);
    let mut ids: Vec<_> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 12);
}
