use chrono::{TimeZone, Utc};
use pqc_guard::cbom::cyclonedx::to_cbom;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use pqc_guard::scanner::ScanReport;

fn finding(primitive: &str, risk: QuantumRisk, line: usize) -> CryptoFinding {
    CryptoFinding {
        id: format!("id-{line}"),
        fingerprint: format!("fp-{line}"),
        rule_id: "pqc-rsa-keygen".into(),
        file_path: "a.go".into(),
        line_start: line,
        line_end: line,
        language: "go".into(),
        primitive: primitive.into(),
        bits: None,
        curve: None,
        risk,
        code_snippet: "rsa.GenerateKey(...)".into(),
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
fn dedupes_algorithms_and_lists_occurrences() {
    let r = report(vec![
        finding("RSA-2048", QuantumRisk::Critical, 3),
        finding("RSA-2048", QuantumRisk::Critical, 9),
        finding("TLS", QuantumRisk::Moderate, 12),
    ]);
    let bom = to_cbom(
        &r,
        Utc.with_ymd_and_hms(2026, 12, 9, 0, 0, 0).unwrap(),
    );
    assert_eq!(bom["specVersion"], "1.6");
    let comps = bom["components"].as_array().unwrap();
    assert_eq!(comps.len(), 2);
    let rsa = comps.iter().find(|c| c["name"] == "RSA-2048").unwrap();
    assert_eq!(rsa["cryptoProperties"]["assetType"], "algorithm");
    assert_eq!(
        rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        0
    );
    assert_eq!(rsa["evidence"]["occurrences"].as_array().unwrap().len(), 2);
    let tls = comps.iter().find(|c| c["name"] == "TLS").unwrap();
    assert_eq!(tls["cryptoProperties"]["assetType"], "protocol");
    assert_eq!(tls["cryptoProperties"]["protocolProperties"]["type"], "tls");
}

#[test]
fn serial_number_is_stable_for_same_findings() {
    let a = to_cbom(
        &report(vec![finding("RSA-2048", QuantumRisk::Critical, 3)]),
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
    );
    let b = to_cbom(
        &report(vec![finding("RSA-2048", QuantumRisk::Critical, 3)]),
        Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap(),
    );
    assert_eq!(a["serialNumber"], b["serialNumber"]);
    assert_eq!(a["metadata"]["timestamp"], "2026-01-01T00:00:00Z");
}
