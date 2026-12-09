use pqc_guard::scanner::engine::{Language, scan_source};
use std::fs;

#[test]
fn finds_cpp_primitives() {
    let src = fs::read_to_string("tests/fixtures/cpp/vulnerable.cpp").unwrap();
    let findings = scan_source(Language::Cpp, "vulnerable.cpp", &src).unwrap();
    let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    println!("{:?}", ids);
    assert!(ids.contains(&"pqc-rsa-keygen"));
    assert!(ids.contains(&"pqc-sha1"));
}
