use pqc_guard::scanner::engine::{Language, scan_source};
use std::fs;

#[test]
fn finds_each_rust_primitive_once() {
    let src = fs::read_to_string("tests/fixtures/rust/vulnerable.rs").unwrap();
    let f = scan_source(Language::Rust, "vulnerable.rs", &src).unwrap();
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
            ("pqc-ecdh-exchange", "ECDH-P-256"),
            ("pqc-ecdh-exchange", "ECDH-X25519"),
            ("pqc-ecdsa-keygen", "ECDSA-P-256"),
            ("pqc-eddsa-keygen", "EdDSA"),
            ("pqc-rsa-keygen", "RSA-2048"),
            ("pqc-ecdsa-keygen", "ECDSA"),
            ("pqc-ecdsa-keygen", "ECDSA"),
        ]
    );
}

#[test]
fn rust_decoys_and_clean_files_produce_nothing() {
    for name in ["decoys.rs", "clean.rs"] {
        let src = fs::read_to_string(format!("tests/fixtures/rust/{name}")).unwrap();
        assert!(
            scan_source(Language::Rust, name, &src).unwrap().is_empty(),
            "{name}"
        );
    }
}
