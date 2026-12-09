use pqc_guard::scanner::engine::{scan_source, Language};

const GO_RSA: &str = "package main\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\n";

#[test]
fn detects_rsa_keygen_with_bits_and_line() {
    let f = scan_source(Language::Go, "a.go", GO_RSA).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "pqc-rsa-keygen");
    assert_eq!(f[0].primitive, "RSA-2048");
    assert_eq!(f[0].line_start, 2);
    assert!(f[0].code_snippet.contains("GenerateKey"));
    assert!(f[0].recommended_crate_or_pkg.contains("crypto/mlkem"));
    assert!(!f[0].id.is_empty());
    assert!(!f[0].fingerprint.is_empty());
}

#[test]
fn ignores_calls_inside_comments() {
    let src = "package main\n// rsa.GenerateKey(rand.Reader, 2048)\nfunc f() {}\n";
    assert!(scan_source(Language::Go, "a.go", src).unwrap().is_empty());
}

#[test]
fn is_deterministic_and_fingerprint_ignores_line_shift() {
    let a = scan_source(Language::Go, "a.go", GO_RSA).unwrap();
    let b = scan_source(Language::Go, "a.go", GO_RSA).unwrap();
    assert_eq!(a[0].id, b[0].id);
    let moved = format!("// moved\n{GO_RSA}");
    let c = scan_source(Language::Go, "a.go", &moved).unwrap();
    assert_eq!(a[0].fingerprint, c[0].fingerprint);
    assert_ne!(a[0].id, c[0].id);
}

#[test]
fn handles_crlf_and_unicode_without_shifting_lines() {
    let src = "package main\r\n// héllo 🚀\r\nfunc f() { rsa.GenerateKey(rand.Reader, 2048) }\r\n";
    let f = scan_source(Language::Go, "a.go", src).unwrap();
    assert_eq!(f[0].line_start, 3);
    assert!(!f[0].code_snippet.contains('\r'));
}

#[test]
fn syntax_errors_do_not_panic() {
    let src = "package main\nfunc f( {\n rsa.GenerateKey(rand.Reader, 2048)\n}\n";
    assert!(scan_source(Language::Go, "a.go", src).is_ok());
}

#[test]
fn every_query_capture_has_a_rule() {
    for (_lang, capture) in pqc_guard::scanner::engine::all_captures() {
        if capture.starts_with("pqc.") {
            assert!(
                pqc_guard::scanner::rules::lookup_rule(&capture).is_some(),
                "{capture}"
            );
        }
    }
}
