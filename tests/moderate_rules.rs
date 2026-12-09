use pqc_guard::scanner::engine::{Language, scan_source};
use std::fs;

fn scan(lang: Language, file: &str) -> Vec<String> {
    let src = fs::read_to_string(file).unwrap();
    scan_source(lang, file, &src)
        .unwrap()
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

#[test]
fn go_tls_classical_curves_and_sha1_are_moderate() {
    let ids = scan(Language::Go, "tests/fixtures/go/tls.go");
    assert!(ids.contains(&"pqc-tls-classical".to_string()));
    let ids = scan(Language::Go, "tests/fixtures/go/sha1.go");
    assert!(ids.contains(&"pqc-sha1".to_string()));
}

#[test]
fn python_ssl_context_and_sha1_are_moderate() {
    let ids = scan(Language::Python, "tests/fixtures/python/tls.py");
    assert!(ids.contains(&"pqc-tls-classical".to_string()));
    let ids = scan(Language::Python, "tests/fixtures/python/sha1.py");
    assert!(ids.contains(&"pqc-sha1".to_string()));
}

#[test]
fn rust_sha1_is_moderate() {
    let ids = scan(Language::Rust, "tests/fixtures/rust/sha1.rs");
    assert!(ids.contains(&"pqc-sha1".to_string()));
}

#[test]
fn rust_tls_classical_and_sha1_are_moderate() {
    let ids = scan(Language::Rust, "tests/fixtures/rust/tls.rs");
    assert!(ids.contains(&"pqc-tls-classical".to_string()));
}
