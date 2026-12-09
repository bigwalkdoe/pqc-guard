use pqc_guard::scanner::engine::{Language, scan_source};
use std::fs;

#[test]
fn finds_python_asymmetric_key_generation() {
    let src = fs::read_to_string("tests/fixtures/python/vulnerable.py").unwrap();
    let f = scan_source(Language::Python, "vulnerable.py", &src).unwrap();
    let got: Vec<_> = f
        .iter()
        .map(|x| (x.rule_id.as_str(), x.primitive.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("pqc-rsa-keygen", "RSA-2048"),
            ("pqc-ecdsa-keygen", "ECDSA-P-256"),
            ("pqc-dsa-keygen", "DSA-2048"),
            ("pqc-dh-keygen", "DH-2048"),
            ("pqc-eddsa-keygen", "EdDSA"),
            ("pqc-ecdh-keygen", "ECDH"),
            ("pqc-ecdh-exchange", "ECDH"),
            ("pqc-ecdh-exchange", "ECDH"),
        ]
    );
}

#[test]
fn python_decoys_and_clean_files_produce_nothing() {
    for name in ["decoys.py", "clean.py"] {
        let src = fs::read_to_string(format!("tests/fixtures/python/{name}")).unwrap();
        assert!(
            scan_source(Language::Python, name, &src)
                .unwrap()
                .is_empty(),
            "{name}"
        );
    }
}
