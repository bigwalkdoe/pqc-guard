use pqc_guard::scanner::rules::{QuantumRisk, RULES, lookup_rule};

#[test]
fn every_rule_id_is_unique_and_fields_are_filled() {
    let mut ids: Vec<_> = RULES.iter().map(|r| r.rule_id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), RULES.len());
    assert_eq!(RULES.len(), 12);
    for rule in RULES {
        assert!(!rule.capture.is_empty());
        assert!(rule.capture.starts_with("pqc."));
        assert!(!rule.nist_replacement.is_empty());
        assert!(rule.help_uri.starts_with("https://csrc.nist.gov/"));
        assert!(!rule.packages.go.is_empty());
    }
}

#[test]
fn lookup_returns_risk_and_language_package() {
    let rule = lookup_rule("pqc.rsa.keygen").expect("rule");
    assert_eq!(rule.risk, QuantumRisk::Critical);
    let enc = lookup_rule("pqc.rsa.encrypt").expect("rule");
    assert_eq!(
        enc.packages.for_language("go"),
        Some("crypto/mlkem (Go 1.24+) or github.com/cloudflare/circl/kem")
    );
    assert_eq!(lookup_rule("pqc.unknown"), None);
    assert_eq!(QuantumRisk::Moderate.as_str(), "moderate");
}
