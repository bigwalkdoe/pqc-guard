use crate::scanner::{CryptoFinding, QuantumRisk};
use std::process::Command;

pub fn scan_endpoint(endpoint: &str) -> Result<Vec<CryptoFinding>, String> {
    let output = Command::new("openssl")
        .args(["s_client", "-connect", endpoint, "-showcerts"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("openssl not available: {e}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    // extract first PEM cert
    let start = text
        .find("-----BEGIN CERTIFICATE-----")
        .ok_or("no cert found")?;
    let end = text[start..]
        .find("-----END CERTIFICATE-----")
        .ok_or("no cert end")?
        + start
        + "-----END CERTIFICATE-----".len();
    let pem = &text[start..end];

    // parse with x509-parser
    use x509_parser::pem::parse_x509_pem;
    let (_, pem_obj) = parse_x509_pem(pem.as_bytes()).map_err(|e| format!("pem parse: {e}"))?;
    let cert = pem_obj
        .parse_x509()
        .map_err(|e| format!("cert parse: {e}"))?;

    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.to_string();
    let primitive = if oid == "1.2.840.113549.1.1.1" {
        "RSA".to_string()
    } else if oid == "1.2.840.10045.2.1" {
        "ECDSA".to_string()
    } else if oid == "1.3.101.112" {
        "EdDSA".to_string()
    } else if oid == "1.2.840.10040.4.1" {
        "DSA".to_string()
    } else {
        return Ok(vec![]);
    };
    let fingerprint = uuid5(&format!("{endpoint}\x1ftls:{primitive}"));
    let id = uuid5(&format!("{fingerprint}\x1f1"));
    Ok(vec![CryptoFinding {
        id,
        fingerprint,
        rule_id: "pqc-tls-endpoint".to_string(),
        file_path: endpoint.to_string(),
        line_start: 1,
        line_end: 1,
        language: "tls".to_string(),
        primitive,
        bits: None,
        curve: None,
        risk: QuantumRisk::Critical,
        code_snippet: String::new(),
        nist_replacement: "Migrate to ML-KEM (FIPS 203) / ML-DSA (FIPS 204)".to_string(),
        recommended_crate_or_pkg: "rustls + aws-lc-rs".to_string(),
    }])
}

fn uuid5(name: &str) -> String {
    use uuid::Uuid;
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}
