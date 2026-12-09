use pqc_guard::playbook::lookup;

#[test]
fn every_language_family_and_mode_resolves_to_code() {
    for lang in ["go", "python", "rust"] {
        for (primitive, modes) in [
            ("ECDH", ["hybrid", "pure"]),
            ("ECDSA", ["hybrid", "pure"]),
        ] {
            for mode in modes {
                let text = lookup(lang, primitive, mode).unwrap();
                assert!(text.contains("```"), "{lang} {primitive} {mode}");
                assert!(text.contains("scan_codebase"), "{lang} {primitive} {mode}");
            }
        }
    }
}

#[test]
fn rsa_returns_both_recipes_and_tls_notes_signatures() {
    let rsa = lookup("go", "RSA", "hybrid").unwrap();
    assert!(rsa.contains("Key establishment recipe"));
    assert!(rsa.contains("Signature recipe"));
    let tls = lookup("python", "TLS", "hybrid").unwrap();
    assert!(tls.contains("FIPS 204"));
}

#[test]
fn unknown_inputs_are_errors_not_prose() {
    assert!(lookup("java", "RSA", "hybrid").is_err());
    assert!(lookup("go", "AES", "hybrid").is_err());
    assert!(lookup("go", "RSA", "sideways").is_err());
}
