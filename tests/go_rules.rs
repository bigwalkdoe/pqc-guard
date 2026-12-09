use pqc_guard::scanner::engine::{Language, scan_source};
use std::fs;

fn scan(name: &str) -> Vec<pqc_guard::scanner::rules::CryptoFinding> {
    let src = fs::read_to_string(format!("tests/fixtures/go/{name}")).unwrap();
    scan_source(Language::Go, name, &src).unwrap()
}

#[test]
fn finds_each_go_asymmetric_primitive_once() {
    let f = scan("vulnerable.go");
    let got: Vec<_> = f
        .iter()
        .map(|x| (x.rule_id.as_str(), x.primitive.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("pqc-rsa-keygen", "RSA-2048"),
            ("pqc-rsa-encrypt", "RSA"),
            ("pqc-rsa-sign", "RSA"),
            ("pqc-ecdsa-keygen", "ECDSA-P-256"),
            ("pqc-ecdsa-sign", "ECDSA"),
            ("pqc-ecdh-keygen", "ECDH-P-256"),
            ("pqc-ecdh-keygen", "ECDH-X25519"),
            ("pqc-dsa-keygen", "DSA"),
            ("pqc-eddsa-keygen", "EdDSA"),
        ]
    );
    assert!(f.iter().all(|x| x.line_start >= 13));
}

#[test]
fn decoys_and_clean_files_produce_nothing() {
    assert!(scan("decoys.go").is_empty());
    assert!(scan("clean.go").is_empty());
}
