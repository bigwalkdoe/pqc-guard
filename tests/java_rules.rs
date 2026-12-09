use pqc_guard::scanner::engine::{Language, scan_source};
use std::fs;

#[test]
fn finds_java_primitives() {
    let src = fs::read_to_string("tests/fixtures/java/vulnerable.java").unwrap();
    let findings = scan_source(Language::Java, "vulnerable.java", &src).unwrap();
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    println!("{:?}", ids);
    assert!(ids.contains(&"pqc-rsa-keygen"));
    assert!(ids.contains(&"pqc-ecdsa-keygen"));
    assert!(ids.contains(&"pqc-rsa-encrypt"));
    assert!(ids.contains(&"pqc-sha1"));
}
