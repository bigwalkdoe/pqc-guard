use crate::scanner::{CryptoFinding, QuantumRisk};
use std::path::Path;

const CRYPTO_MARKERS: &[&str] = &[
    "libcrypto",
    "libssl",
    "libring",
    "liboqs",
    "libgcrypt",
    "libgnutls",
    "RSA_",
    "ECDSA_",
    "EVP_PKEY",
];

pub fn is_binary(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    if bytes.len() < 4 {
        return false;
    }
    // ELF, Mach-O, PE magic
    (bytes[0] == 0x7f && bytes[1] == b'E' && bytes[2] == b'L' && bytes[3] == b'F')
        || (bytes[0] == 0xfe && bytes[1] == 0xed && bytes[2] == 0xfa)
        || (bytes[0] == b'M' && bytes[1] == b'Z')
}

pub fn scan_binary(root: &Path, path: &Path) -> Vec<CryptoFinding> {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string();
    let Ok(bytes) = std::fs::read(path) else {
        return vec![];
    };
    // extract printable ASCII runs >= 6
    let mut strings = Vec::new();
    let mut cur = String::new();
    for &b in &bytes {
        if (32..=126).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= 6 {
                strings.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 6 {
        strings.push(cur);
    }

    let mut found_markers: Vec<&str> = Vec::new();
    for m in CRYPTO_MARKERS {
        if strings.iter().any(|s| s.contains(m)) {
            found_markers.push(m);
        }
    }
    if found_markers.is_empty() {
        return vec![];
    }
    let primitive = format!("BIN-{}", found_markers.join(","));
    let fingerprint = uuid5(&format!("{rel}\x1fbinary:{primitive}"));
    let id = uuid5(&format!("{fingerprint}\x1f1"));
    vec![CryptoFinding {
        id,
        fingerprint,
        rule_id: "pqc-binary-crypto".to_string(),
        file_path: rel,
        line_start: 1,
        line_end: 1,
        language: "binary".to_string(),
        primitive,
        bits: None,
        curve: None,
        risk: QuantumRisk::Moderate,
        code_snippet: found_markers.join(", "),
        nist_replacement: "Inspect linked crypto libraries for PQC readiness".to_string(),
        recommended_crate_or_pkg: "openssl / ring / liboqs".to_string(),
    }]
}

fn uuid5(name: &str) -> String {
    use uuid::Uuid;
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}
