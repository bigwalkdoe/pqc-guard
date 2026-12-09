use crate::scanner::{CryptoFinding, QuantumRisk};
use std::process::Command;
use std::time::Duration;

pub fn scan_endpoint(endpoint: &str) -> Result<Vec<CryptoFinding>, String> {
    let child = Command::new("openssl")
        .args([
            "s_client",
            "-connect",
            endpoint,
            "-showcerts",
            "-servername",
            endpoint.split(':').next().unwrap_or(endpoint),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("openssl not available: {e}"))?;

    // Wait with timeout
    let output = wait_with_timeout(child, Duration::from_secs(15))?;

    let text = String::from_utf8_lossy(&output.stdout).to_string();
    if text.is_empty() {
        return Err(format!(
            "no output from openssl: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    // Extract all PEM certs
    let mut findings = Vec::new();
    let mut idx = 0;
    while let Some(s) = text[idx..].find("-----BEGIN CERTIFICATE-----") {
        let abs = idx + s;
        let rest = &text[abs..];
        let e = match rest.find("-----END CERTIFICATE-----") {
            Some(x) => x + "-----END CERTIFICATE-----".len(),
            None => break,
        };
        let pem = &text[abs..abs + e];
        idx = abs + e;

        use x509_parser::pem::parse_x509_pem;
        let Ok((_, pem_obj)) = parse_x509_pem(pem.as_bytes()) else {
            continue;
        };
        let Ok(cert) = pem_obj.parse_x509() else {
            continue;
        };

        let spki = cert.public_key();
        let key_oid = spki.algorithm.algorithm.to_string();
        let sig_oid = cert.signature_algorithm.algorithm.to_string();

        let mut primitives = Vec::new();
        if let Some(p) = oid_to_primitive(&key_oid) {
            primitives.push(("key", p));
        }
        if let Some(p) = sig_oid_to_primitive(&sig_oid) {
            primitives.push(("sig", p));
        }

        for (kind, prim) in primitives {
            let fingerprint = uuid5(&format!("{endpoint}\x1ftls:{prim}:{kind}"));
            let id = uuid5(&format!("{fingerprint}\x1f1"));
            findings.push(CryptoFinding {
                id,
                fingerprint,
                rule_id: "pqc-tls-endpoint".to_string(),
                file_path: endpoint.to_string(),
                line_start: 1,
                line_end: 1,
                language: "tls".to_string(),
                primitive: prim,
                bits: None,
                curve: None,
                risk: QuantumRisk::Critical,
                code_snippet: String::new(),
                nist_replacement: "Migrate to ML-KEM (FIPS 203) / ML-DSA (FIPS 204)".to_string(),
                recommended_crate_or_pkg: "rustls + aws-lc-rs".to_string(),
            });
        }
    }

    // dedup by primitive
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.primitive.clone()));

    if findings.is_empty() {
        // Could be PQC or unknown; report as info? Return empty = no classical found
    }
    Ok(findings)
}

fn oid_to_primitive(oid: &str) -> Option<String> {
    match oid {
        "1.2.840.113549.1.1.1" => Some("RSA".to_string()),
        "1.2.840.10045.2.1" => Some("ECDSA".to_string()),
        "1.3.101.112" => Some("EdDSA".to_string()),
        "1.2.840.10040.4.1" => Some("DSA".to_string()),
        _ => None,
    }
}

fn sig_oid_to_primitive(oid: &str) -> Option<String> {
    // signature algorithm OIDs
    if oid.starts_with("1.2.840.113549.1.1.") {
        // rsa pkcs1 / pss
        return Some("RSA".to_string());
    }
    if oid == "1.2.840.10045.4.3.2" || oid == "1.2.840.10045.4.3.3" || oid == "1.2.840.10045.4.3.4"
    {
        return Some("ECDSA".to_string());
    }
    if oid == "1.3.101.112" {
        return Some("EdDSA".to_string());
    }
    None
}

fn wait_with_timeout(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    use std::time::Instant;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child.wait_with_output().map_err(|e| e.to_string());
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    return Err("openssl timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn uuid5(name: &str) -> String {
    use uuid::Uuid;
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}
