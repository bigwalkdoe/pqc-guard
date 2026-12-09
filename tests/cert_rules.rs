use pqc_guard::scanner::scan_directory;
use std::path::Path;

#[test]
fn scans_rsa_cert_pem() {
    let report = scan_directory(Path::new("tests/fixtures/certs")).unwrap();
    let rsa = report
        .findings
        .iter()
        .find(|f| f.file_path.ends_with("rsa.pem"));
    assert!(rsa.is_some(), "rsa.pem should produce a finding");
    assert_eq!(rsa.unwrap().primitive, "RSA-2048");
}

#[test]
fn scans_rsa_cert_der() {
    let report = scan_directory(Path::new("tests/fixtures/certs")).unwrap();
    let der = report
        .findings
        .iter()
        .find(|f| f.file_path.ends_with("rsa.der"));
    assert!(der.is_some(), "rsa.der should produce a finding");
}

#[test]
fn scans_ec_cert() {
    let report = scan_directory(Path::new("tests/fixtures/certs")).unwrap();
    let ec = report
        .findings
        .iter()
        .find(|f| f.file_path.ends_with("ec.pem"));
    assert!(ec.is_some(), "ec.pem should produce a finding");
    assert_eq!(ec.unwrap().primitive, "ECDSA");
}
