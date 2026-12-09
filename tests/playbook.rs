use pqc_guard::playbook::{Family, families_for, lookup};

#[test]
fn every_language_family_and_mode_resolves_to_code() {
    for lang in ["go", "python", "rust", "java", "cpp"] {
        for (primitive, modes) in [("ECDH", ["hybrid", "pure"]), ("ECDSA", ["hybrid", "pure"])] {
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
    assert!(lookup("cobol", "RSA", "hybrid").is_err());
    assert!(lookup("go", "AES", "hybrid").is_err());
    assert!(lookup("go", "RSA", "sideways").is_err());
}

#[test]
fn parameterized_primitives_route_to_their_family() {
    assert_eq!(
        families_for("RSA-2048").unwrap(),
        vec![Family::Kem, Family::Signature]
    );
    assert_eq!(
        families_for("ECDSA-P-256").unwrap(),
        vec![Family::Signature]
    );
    assert_eq!(families_for("ECDH-P-256").unwrap(), vec![Family::Kem]);
    assert_eq!(families_for("DSA-2048").unwrap(), vec![Family::Signature]);
    assert_eq!(families_for("DH-2048").unwrap(), vec![Family::Kem]);
    assert_eq!(families_for("TLS").unwrap(), vec![Family::Kem]);

    let rsa = lookup("go", "RSA-2048", "pure").unwrap();
    assert!(rsa.contains("Key establishment recipe"));
    assert!(rsa.contains("Signature recipe"));
    assert!(
        lookup("go", "ECDSA-P-256", "hybrid")
            .unwrap()
            .contains("ML-DSA-65")
    );
    assert!(
        lookup("go", "ECDH-P-256", "hybrid")
            .unwrap()
            .contains("ML-KEM")
    );
}

#[test]
fn errors_name_the_valid_values() {
    let language = lookup("cobol", "RSA", "hybrid").unwrap_err().to_string();
    assert!(
        language.contains("go") && language.contains("python") && language.contains("rust"),
        "{language}"
    );
    let primitive = lookup("go", "AES", "hybrid").unwrap_err().to_string();
    assert!(
        primitive.contains("RSA") && primitive.contains("TLS"),
        "{primitive}"
    );
    let mode = lookup("go", "RSA", "sideways").unwrap_err().to_string();
    assert!(mode.contains("hybrid") && mode.contains("pure"), "{mode}");
}
