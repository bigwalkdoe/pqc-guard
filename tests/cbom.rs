use chrono::{TimeZone, Utc};
use pqc_guard::cbom::cyclonedx::to_cbom;
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::binary::{CryptoKind, DependencyGraphFinding};
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};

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
        partial: false,
        suppressed: vec![],
        dependency_graph: Vec::new(),
        findings,
        warnings: vec![],
        counts: Counts::default(),
    }
}

fn dep_graph_finding() -> DependencyGraphFinding {
    DependencyGraphFinding {
        id: "dg-1".into(),
        fingerprint: "fp-dg-1".into(),
        rule_id: "pqc-binary-dep-graph".into(),
        file_path: "bin/app".into(),
        primitive: "RSA".into(),
        kind: CryptoKind::Asymmetric,
        link: Some("dynamic".into()),
        linked_lib: "libcrypto.so.3".into(),
        risk: QuantumRisk::Critical,
        code_snippet: "RSA imports from libcrypto.so.3".into(),
    }
}

#[test]
fn dedupes_algorithms_and_lists_occurrences() {
    let r = report(vec![
        finding("RSA-2048", QuantumRisk::Critical, 3),
        finding("RSA-2048", QuantumRisk::Critical, 9),
        finding("TLS", QuantumRisk::Moderate, 12),
    ]);
    let bom = to_cbom(&r, Utc.with_ymd_and_hms(2026, 12, 9, 0, 0, 0).unwrap());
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

#[test]
fn distinct_primitives_are_not_collapsed_and_empty_scans_are_valid() {
    let bom = to_cbom(
        &report(vec![
            finding("RSA-2048", QuantumRisk::Critical, 1),
            finding("RSA-4096", QuantumRisk::Critical, 2),
            finding("ECDSA", QuantumRisk::Critical, 3),
        ]),
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
    );
    let comps = bom["components"].as_array().unwrap();
    assert_eq!(comps.len(), 3);
    let refs: std::collections::BTreeSet<_> = comps
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    assert_eq!(refs.len(), 3);

    let empty = to_cbom(
        &report(vec![]),
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
    );
    assert_eq!(empty["components"].as_array().unwrap().len(), 0);
}

#[test]
fn partial_coverage_is_explicit_in_bom_metadata() {
    let mut r = report(vec![finding("RSA-2048", QuantumRisk::Critical, 1)]);
    r.partial = true;
    r.files_skipped = 2;
    r.warnings = vec!["a.go: skipped (too large)".into()];
    let bom = to_cbom(&r, Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap());
    let props = bom["metadata"]["properties"].as_array().unwrap();
    let get = |name: &str| {
        props.iter().find(|p| p["name"] == name).unwrap()["value"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(get("pqc-guard:partial"), "true");
    assert_eq!(get("pqc-guard:filesSkipped"), "2");
    assert!(get("pqc-guard:warnings").contains("too large"));
}

#[test]
fn dependency_graph_findings_appear_as_library_components() {
    let mut r = report(vec![]);
    r.dependency_graph = vec![dep_graph_finding()];
    let bom = to_cbom(&r, Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap());
    let comps = bom["components"].as_array().unwrap();
    assert_eq!(comps.len(), 1);
    let lib = comps.iter().find(|c| c["type"] == "library").unwrap();
    assert_eq!(lib["bom-ref"], "dg-1");
    assert_eq!(lib["name"], "libcrypto.so.3(RSA)");
    let props: Vec<(String, String)> = lib["properties"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["name"].as_str().unwrap().to_string(), p["value"].as_str().unwrap().to_string()))
        .collect();
    assert!(props.contains(&("linked_lib".into(), "libcrypto.so.3".into())));
    assert!(props.contains(&("primitive".into(), "RSA".into())));
    assert!(props.contains(&("kind".into(), "Asymmetric".into())));
    assert!(props.contains(&("link".into(), "dynamic".into())));
    assert!(props.contains(&("risk".into(), "critical".into())));
}

#[test]
fn empty_dependency_graph_leaves_cbom_unchanged() {
    let a = to_cbom(
        &report(vec![]),
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
    );
    assert_eq!(a["components"].as_array().unwrap().len(), 0);
}

#[test]
fn scan_report_serializes_dependency_graph() {
    let mut r = report(vec![]);
    r.dependency_graph = vec![dep_graph_finding()];
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains("dependency_graph"));
    assert!(json.contains("libcrypto.so.3"));
    // Round-trip
    let r2: ScanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(r2.dependency_graph.len(), 1);
    assert_eq!(r2.dependency_graph[0].linked_lib, "libcrypto.so.3");
}

#[test]
fn scan_report_deserializes_without_dependency_graph_field() {
    // Old JSON (without dependency_graph) must still deserialize (backward compat).
    let json = r#"{
        "root": "/repo",
        "files_scanned": 1,
        "files_skipped": 0,
        "findings": [],
        "warnings": [],
        "counts": {"total": 0, "critical": 0, "moderate": 0, "by_language": {}}
    }"#;
    let r: ScanReport = serde_json::from_str(json).unwrap();
    assert!(r.dependency_graph.is_empty());
}
